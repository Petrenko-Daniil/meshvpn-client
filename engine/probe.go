package engine

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"syscall"
	"time"

	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"meshvpn.local/core/path"
)

const (
	defaultProbeTimeout = 5 * time.Second
	minDeepBytes        = 64 << 10
)

// probeConn is an HTTP/1.1 keep-alive connection to the probe target
// through one path, kept between probes: a probe with
// NewHandshake=false rides it instead of opening a new connection to the
// entry, which is what the kernel's probe budget assumes. Behind a silent
// ClientHello drop (lab sni-block) such a probe still sees the established
// flow work, like the application's connections do.
type probeConn struct {
	conn     net.Conn
	br       *bufio.Reader
	used     time.Time
	usedWall time.Time // monotonic-stripped wall time to detect host sleep
}

func (c *probeConn) close() { _ = c.conn.Close() }

// expired reports whether c has been idle longer than idle on either the
// monotonic clock or the wall clock (the monotonic clock pauses across OS
// suspend on Linux).
func (c *probeConn) expired(idle time.Duration) bool {
	now := time.Now()
	if now.Sub(c.used) > idle {
		return true
	}
	return !c.usedWall.IsZero() && now.Round(0).Sub(c.usedWall) > idle
}

// takeProbeConn removes the pooled probe connection of the path, if any and
// not idle for longer than idle.
func (p *meshPath) takeProbeConn(idle time.Duration) *probeConn {
	p.mu.Lock()
	c := p.probeConn
	p.probeConn = nil
	p.mu.Unlock()
	if c != nil && c.expired(idle) {
		c.close()
		return nil
	}
	return c
}

// putProbeConn pools c as the path's probe connection; a connection already
// pooled (a concurrent probe) is closed. Only a path that carries
// connections (or is warm) keeps one: the kernel sends probes without a
// handshake only to such paths, and a removed path keeps nothing.
func (p *meshPath) putProbeConn(c *probeConn) {
	now := time.Now()
	c.used, c.usedWall = now, now.Round(0)
	p.mu.Lock()
	old := p.probeConn
	var drop *probeConn
	if p.removed || (len(p.conns) == 0 && !p.warm) {
		p.probeConn = nil
		drop = c
	} else {
		p.probeConn = c
	}
	p.mu.Unlock()
	if old != nil {
		old.close()
	}
	if drop != nil && drop != old {
		drop.close()
	}
}

// dropProbeConn closes the pooled probe connection (ClosePath, removal).
func (p *meshPath) dropProbeConn() {
	if c := p.takeProbeConn(0); c != nil {
		c.close()
	}
}

// expireProbeConn closes the pooled probe connection when it has been idle
// for longer than idle (called by the sampling loop).
func (p *meshPath) expireProbeConn(idle time.Duration) {
	p.mu.Lock()
	c := p.probeConn
	if c == nil || !c.expired(idle) {
		p.mu.Unlock()
		return
	}
	p.probeConn = nil
	p.mu.Unlock()
	c.close()
}

// carriesConns reports whether the path has an open connection to its
// entry: an application connection, or the warm standby the spec asks for.
func (p *meshPath) carriesConns() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.conns) > 0 || p.warm
}

// probe runs one HTTP probe through a path and emits ProbeResult.
//
// NewHandshake=true: a new connection to the entry (it tests the
// handshake); on success it becomes the path's pooled probe connection.
// NewHandshake=false: the pooled probe connection if there is one; if
// there is none (or the server closed it), a new probe connection only
// while the path carries connections (or is warm), which on a multiplexing
// transport (Hysteria2, XHTTP over HTTP/2) rides the open outer connection
// and otherwise costs one handshake per pool lifetime, not one per probe.
// A path with no open connection answers CauseNoConn without touching the
// network (contract C10).
func (m *meshOutbound) probe(ctx context.Context, pid path.ProbeID, id path.PathID, spec path.ProbeSpec) {
	res := path.ProbeResult{Probe: pid, Path: id, Kind: spec.Kind}
	defer func() { m.e.emit(path.Event{ProbeResult: &res}) }()
	p := m.getPath(id)
	if p == nil {
		res.Cause = "unknown-path"
		return
	}
	timeout := spec.Timeout
	if timeout <= 0 {
		timeout = defaultProbeTimeout
	}
	reqPath := m.e.cfg.ProbeLightPath
	var want uint32
	if spec.Kind == path.ProbeDeep {
		want = max(spec.DeepBytes, minDeepBytes)
		reqPath = fmt.Sprintf(m.e.cfg.ProbeDeepPath, want)
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	target := m.e.probeTarget(id)
	var (
		rtt time.Duration
		n   uint32
		err error
	)
	done := false
	if !spec.NewHandshake {
		if pc := p.takeProbeConn(m.e.cfg.ProbeConnIdle); pc != nil {
			var keep bool
			rtt, n, keep, err = httpRequest(ctx, pc, target, reqPath, time.Now())
			done = !staleConn(err)
			if keep {
				p.putProbeConn(pc)
			} else {
				pc.close()
			}
		}
		if !done && !p.carriesConns() {
			res.Cause = path.CauseNoConn
			return
		}
	}
	if !done {
		started := time.Now()
		var pc *probeConn
		pc, err = dialProbeConn(ctx, p.last(), target)
		if err == nil {
			var keep bool
			rtt, n, keep, err = httpRequest(ctx, pc, target, reqPath, started)
			if keep {
				p.putProbeConn(pc)
			} else {
				pc.close()
			}
		}
	}
	res.RTT, res.Bytes = rtt, n
	switch {
	case err != nil:
		res.Cause = err.Error()
	case n < want:
		res.Cause = fmt.Sprintf("short body %d < %d", n, want)
	default:
		res.OK = true
	}
}

// dialProbeConn opens a connection to target through d.
// The outer sockets it opens are marked as probe sockets (not sampled).
func dialProbeConn(ctx context.Context, d N.Dialer, target string) (*probeConn, error) {
	rec := &dialRecord{}
	conn, err := dialWithDeadline(withDialRecord(ctx, rec), d, N.NetworkTCP, M.ParseSocksaddr(target))
	rec.mu.Lock()
	for _, s := range rec.sockets {
		s.probe.Store(true)
	}
	rec.mu.Unlock()
	if err != nil {
		rec.closeAll()
		return nil, fmt.Errorf("probe connect: %w", err)
	}
	return &probeConn{conn: conn, br: bufio.NewReader(conn)}, nil
}

// httpRequest sends one keep-alive GET over c and reads the whole response.
// It returns the time from started to the response header, the body size
// and whether c may carry another request. The context deadline bounds it;
// when the context ends first the connection is closed (not reusable) and
// the error is the context's.
func httpRequest(ctx context.Context, c *probeConn, target, reqPath string, started time.Time) (time.Duration, uint32, bool, error) {
	if dl, ok := ctx.Deadline(); ok {
		_ = c.conn.SetDeadline(dl)
	}
	stop := context.AfterFunc(ctx, c.close)
	rtt, n, keep, err := roundTripHTTP(c, target, reqPath, started)
	if !stop() {
		// The context ended: the connection was closed under us, and
		// whatever the read saw is a timeout, not a stale connection.
		keep = false
		err = fmt.Errorf("probe: %w", ctx.Err())
	}
	if keep {
		keep = c.conn.SetDeadline(time.Time{}) == nil
	}
	return rtt, n, keep, err
}

func roundTripHTTP(c *probeConn, target, reqPath string, started time.Time) (time.Duration, uint32, bool, error) {
	if _, err := fmt.Fprintf(c.conn, "GET %s HTTP/1.1\r\nHost: %s\r\n\r\n", reqPath, target); err != nil {
		return 0, 0, false, err
	}
	resp, err := http.ReadResponse(c.br, nil)
	if err != nil {
		return 0, 0, false, err
	}
	defer func() { _ = resp.Body.Close() }()
	rtt := time.Since(started)
	n, err := io.Copy(io.Discard, resp.Body)
	size := uint32(min(n, int64(^uint32(0)))) //nolint:gosec // clamped above
	if err != nil {
		return rtt, size, false, err
	}
	keep := !resp.Close && c.br.Buffered() == 0
	if resp.StatusCode/100 != 2 {
		return rtt, size, keep, fmt.Errorf("status %d", resp.StatusCode)
	}
	return rtt, size, keep, nil
}

// staleConn reports whether a request over a pooled connection failed
// because the connection was already gone (the server or a hop closed the
// idle keep-alive connection), not because the path does not carry data:
// the request is then retried on a new connection. A timeout is never
// stale.
func staleConn(err error) bool {
	var ne net.Error
	if err == nil || (errors.As(err, &ne) && ne.Timeout()) || errors.Is(err, context.DeadlineExceeded) {
		return false
	}
	return errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, net.ErrClosed) ||
		errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.EPIPE)
}

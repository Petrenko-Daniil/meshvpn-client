package engine

import (
	"context"
	"net"
	"sync"
	"sync/atomic"
	"syscall"

	"github.com/sagernet/sing-box/adapter"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"meshvpn.local/core/path"
)

// socketDialer is the root of a path: the first hop's detour points to it,
// so every outer socket of the path is opened here. It owns the socket,
// which gives mesh the file descriptor (TCP_INFO) and the ability to close
// it. It implements adapter.Outbound only so that the stock DetourDialer
// accepts it; it is never registered in the box's OutboundManager.
type socketDialer struct {
	tag  string
	path *meshPath
	base N.Dialer // built from the first hop's own dial options
	e    *Engine
}

func (d *socketDialer) Type() string           { return "mesh-socket" }
func (d *socketDialer) Tag() string            { return d.tag }
func (d *socketDialer) Network() []string      { return []string{N.NetworkTCP, N.NetworkUDP} }
func (d *socketDialer) Dependencies() []string { return nil }

func (d *socketDialer) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	conn, err := d.base.DialContext(ctx, network, destination)
	if err != nil {
		return nil, err
	}
	sc := &socketConn{Conn: conn, id: path.SocketID(d.e.ids.Add(1)), raw: rawConnOf(conn), path: d.path}
	d.path.mu.Lock()
	if d.path.removed {
		d.path.mu.Unlock()
		_ = conn.Close()
		return nil, net.ErrClosed
	}
	d.path.sockets[sc.id] = sc
	d.path.mu.Unlock()
	if rec := dialRecordFrom(ctx); rec != nil {
		if !rec.add(sc) {
			_ = sc.Close()
			return nil, net.ErrClosed
		}
	}
	return sc, nil
}

func (d *socketDialer) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	return d.base.ListenPacket(ctx, destination)
}

var _ adapter.Outbound = (*socketDialer)(nil)

// socketConn is an outer socket of a path.
type socketConn struct {
	net.Conn
	id        path.SocketID
	raw       syscall.RawConn // nil if the conn is not a kernel socket
	path      *meshPath
	closeOnce sync.Once
	// probe: the socket was opened for a probe connection (probe.go). It
	// is not sampled: a kept probe connection idles between probes, and an
	// idle socket's TCP_INFO is not evidence about the path (field runs:
	// idle kept connections of XHTTP paths read as stalls every ~2 min).
	// A stuck probe connection shows as a failed probe instead.
	probe atomic.Bool
}

func (c *socketConn) Close() error {
	c.closeOnce.Do(func() {
		c.path.mu.Lock()
		delete(c.path.sockets, c.id)
		c.path.mu.Unlock()
	})
	return c.Conn.Close()
}

// Upstream lets sing's helpers unwrap to the real socket.
func (c *socketConn) Upstream() any { return c.Conn }

// rawConnOf finds the kernel socket under sing's wrappers.
func rawConnOf(conn net.Conn) syscall.RawConn {
	var cur any = conn
	for i := 0; i < 8 && cur != nil; i++ {
		if sc, ok := cur.(syscall.Conn); ok {
			if raw, err := sc.SyscallConn(); err == nil {
				return raw
			}
		}
		u, ok := cur.(interface{ Upstream() any })
		if !ok {
			return nil
		}
		cur = u.Upstream()
	}
	return nil
}

// dialRecord collects the outer sockets opened while dialing one
// connection, mapping the connection to its sockets (when the transport does
// not multiplex).
type dialRecord struct {
	mu        sync.Mutex
	closed    bool
	hasOpened bool
	sockets   []*socketConn
}

func (r *dialRecord) add(s *socketConn) bool {
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return false
	}
	r.hasOpened = true
	r.sockets = append(r.sockets, s)
	r.mu.Unlock()
	return true
}

func (r *dialRecord) opened() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.hasOpened
}

func (r *dialRecord) closeAll() {
	if r == nil {
		return
	}
	r.mu.Lock()
	r.closed = true
	socks := r.sockets
	r.sockets = nil
	r.mu.Unlock()
	for _, s := range socks {
		_ = s.Close()
	}
}

type dialRecordKey struct{}

func withDialRecord(ctx context.Context, r *dialRecord) context.Context {
	return context.WithValue(ctx, dialRecordKey{}, r)
}

func dialRecordFrom(ctx context.Context) *dialRecord {
	r, _ := ctx.Value(dialRecordKey{}).(*dialRecord)
	return r
}

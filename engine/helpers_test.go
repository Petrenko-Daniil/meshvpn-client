package engine_test

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"meshvpn.local/client/engine"
	"meshvpn.local/core/path"
)

const (
	testPortMin = 24000
	testPortMax = 30000
)

var (
	usedTestPortsMu sync.Mutex
	nextTestTCPPort uint16 = testPortMin
	usedTestTCP            = map[uint16]bool{}
)

// loopbackDefaultInterface returns "lo" when loopback is up so hermetic
// loopback tests do not depend on a host default route (sing-box otherwise
// logs "missing default interface" and pauses WireGuard/AWG endpoints).
func loopbackDefaultInterface() string {
	if ifi, err := net.InterfaceByName("lo"); err == nil && ifi.Flags&net.FlagUp != 0 {
		return "lo"
	}
	return ""
}

// freeTCPPort reserves a free loopback TCP port outside the kernel's ephemeral
// outbound range (32768..60999) so concurrent outbound dials cannot steal it
// before sing-box or Xray binds it. The reservation is released on test cleanup.
func freeTCPPort(t *testing.T) uint16 {
	t.Helper()
	for range testPortMax - testPortMin {
		usedTestPortsMu.Lock()
		p := nextTestTCPPort
		nextTestTCPPort++
		if nextTestTCPPort >= testPortMax {
			nextTestTCPPort = testPortMin
		}
		if usedTestTCP[p] {
			usedTestPortsMu.Unlock()
			continue
		}
		ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", p))
		if err != nil {
			usedTestPortsMu.Unlock()
			continue
		}
		_ = ln.Close()
		usedTestTCP[p] = true
		usedTestPortsMu.Unlock()
		t.Cleanup(func() {
			usedTestPortsMu.Lock()
			delete(usedTestTCP, p)
			usedTestPortsMu.Unlock()
		})
		return p
	}
	t.Fatal("no free TCP test port in reserved range")
	return 0
}

// socksHop is a minimal SOCKS5 server (CONNECT, no auth) used as a hop.
// A blackholed hop accepts TCP and never answers (a censor's freeze).
type socksHop struct {
	ln        net.Listener
	blackhole atomic.Bool
	accepted  atomic.Int64
	mu        sync.Mutex
	conns     map[net.Conn]struct{}
	wg        sync.WaitGroup
}

func newSocksHop(t *testing.T) *socksHop {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	h := &socksHop{ln: ln, conns: map[net.Conn]struct{}{}}
	h.wg.Add(1)
	go h.serve()
	t.Cleanup(h.close)
	return h
}

func (h *socksHop) port() int { return h.ln.Addr().(*net.TCPAddr).Port }

func (h *socksHop) track(c net.Conn, add bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if add {
		h.conns[c] = struct{}{}
	} else {
		delete(h.conns, c)
	}
}

func (h *socksHop) close() {
	_ = h.ln.Close()
	h.mu.Lock()
	for c := range h.conns {
		_ = c.Close()
	}
	h.mu.Unlock()
	h.wg.Wait()
}

func (h *socksHop) serve() {
	defer h.wg.Done()
	for {
		c, err := h.ln.Accept()
		if err != nil {
			return
		}
		h.accepted.Add(1)
		h.track(c, true)
		h.wg.Add(1)
		go func() {
			defer h.wg.Done()
			defer h.track(c, false)
			defer func() { _ = c.Close() }()
			if h.blackhole.Load() {
				_, _ = io.Copy(io.Discard, c)
				return
			}
			h.handle(c)
		}()
	}
}

func (h *socksHop) handle(c net.Conn) {
	buf := make([]byte, 262)
	if _, err := io.ReadFull(c, buf[:2]); err != nil {
		return
	}
	if _, err := io.ReadFull(c, buf[:buf[1]]); err != nil {
		return
	}
	if _, err := c.Write([]byte{5, 0}); err != nil {
		return
	}
	if _, err := io.ReadFull(c, buf[:4]); err != nil {
		return
	}
	var host string
	switch buf[3] {
	case 1:
		if _, err := io.ReadFull(c, buf[:4]); err != nil {
			return
		}
		host = net.IP(buf[:4]).String()
	case 3:
		if _, err := io.ReadFull(c, buf[:1]); err != nil {
			return
		}
		n := int(buf[0])
		if _, err := io.ReadFull(c, buf[:n]); err != nil {
			return
		}
		host = string(buf[:n])
	default:
		return
	}
	if _, err := io.ReadFull(c, buf[:2]); err != nil {
		return
	}
	port := binary.BigEndian.Uint16(buf[:2])
	up, err := net.DialTimeout("tcp", net.JoinHostPort(host, strconv.Itoa(int(port))), 2*time.Second)
	if err != nil {
		_, _ = c.Write([]byte{5, 5, 0, 1, 0, 0, 0, 0, 0, 0})
		return
	}
	defer func() { _ = up.Close() }()
	if _, err := c.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0}); err != nil {
		return
	}
	go func() { _, _ = io.Copy(up, c); _ = up.Close() }()
	_, _ = io.Copy(c, up)
}

// echoServer echoes every TCP connection until closed.
func echoServer(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	var mu sync.Mutex
	conns := map[net.Conn]struct{}{}
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			conns[c] = struct{}{}
			mu.Unlock()
			wg.Add(1)
			go func() {
				defer wg.Done()
				_, _ = io.Copy(c, c)
				_ = c.Close()
			}()
		}
	}()
	t.Cleanup(func() {
		_ = ln.Close()
		mu.Lock()
		for c := range conns {
			_ = c.Close()
		}
		mu.Unlock()
		wg.Wait()
	})
	return ln.Addr().String()
}

// probeServer serves /generate_204 and /bytes?n=N.
func probeServer(t *testing.T) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/generate_204", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
	mux.HandleFunc("/bytes", func(w http.ResponseWriter, r *http.Request) {
		n, _ := strconv.Atoi(r.URL.Query().Get("n"))
		_, _ = w.Write(bytes.Repeat([]byte{'x'}, n))
	})
	s := httptest.NewServer(mux)
	t.Cleanup(s.Close)
	return s
}

// switchDecider returns a decision that tests can change at any time.
type switchDecider struct {
	mu    sync.Mutex
	d     path.Decision
	metas []path.ConnMeta
}

func (s *switchDecider) set(d path.Decision) {
	s.mu.Lock()
	s.d = d
	s.mu.Unlock()
}

func (s *switchDecider) Route(m path.ConnMeta) path.Decision {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.metas = append(s.metas, m)
	return s.d
}

// bench is one engine with SOCKS hops as paths.
type bench struct {
	t        *testing.T
	probeSrv *httptest.Server
	seq      path.ProbeID
	eng      *engine.Engine
	dec      *switchDecider
	hops     map[path.PathID]*socksHop
	echo     string
	evMu     sync.Mutex
	events   []path.Event
	done     chan struct{}
}

func specs(ids ...path.PathID) []path.PathSpec {
	out := make([]path.PathSpec, 0, len(ids))
	for _, id := range ids {
		out = append(out, path.PathSpec{ID: id, Hops: []path.Hop{{Node: string(id), Transport: "socks"}}})
	}
	return out
}

func newBench(t *testing.T, ids ...path.PathID) *bench {
	t.Helper()
	return newBenchWith(t, nil, ids...)
}

// newBenchWith uses the given hop JSON for some paths and a test SOCKS5
// hop for every other one.
func newBenchWith(t *testing.T, custom map[path.PathID]string, ids ...path.PathID) *bench {
	t.Helper()
	b := &bench{t: t, dec: &switchDecider{}, hops: map[path.PathID]*socksHop{}, echo: echoServer(t), done: make(chan struct{}), probeSrv: probeServer(t)}
	for _, id := range ids {
		if _, ok := custom[id]; !ok {
			b.hops[id] = newSocksHop(t)
		}
	}
	b.dec.set(path.Decision{Path: ids[0], Reason: path.ReasonPrimary})
	eng, err := engine.New(engine.Config{
		Listen:  fmt.Sprintf("127.0.0.1:%d", freeTCPPort(t)),
		Decider: b.dec,
		Resolver: func(s path.PathSpec) ([]json.RawMessage, error) {
			if raw, ok := custom[s.ID]; ok {
				return []json.RawMessage{json.RawMessage(raw)}, nil
			}
			h, ok := b.hops[s.ID]
			if !ok {
				return nil, fmt.Errorf("no hop for %s", s.ID)
			}
			return []json.RawMessage{json.RawMessage(fmt.Sprintf(
				`{"type":"socks","tag":"x","server":"127.0.0.1","server_port":%d,"version":"5"}`, h.port()))}, nil
		},
		ProbeTarget:    b.probeSrv.Listener.Addr().String(),
		DialTimeout:    2 * time.Second,
		SampleInterval: 50 * time.Millisecond,
		LogLevel:       "error",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := eng.Start(); err != nil {
		t.Fatal(err)
	}
	b.eng = eng
	go func() {
		defer close(b.done)
		for ev := range eng.Events() {
			b.evMu.Lock()
			b.events = append(b.events, ev)
			b.evMu.Unlock()
		}
	}()
	t.Cleanup(func() {
		if err := eng.Shutdown(); err != nil {
			t.Errorf("shutdown: %v", err)
		}
		<-b.done
	})
	if err := eng.EnsurePaths(context.Background(), specs(ids...)); err != nil {
		t.Fatal(err)
	}
	return b
}

// waitEvent waits for the first event that matches.
func (b *bench) waitEvent(what string, match func(path.Event) bool) path.Event {
	b.t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		b.evMu.Lock()
		for _, ev := range b.events {
			if match(ev) {
				b.evMu.Unlock()
				return ev
			}
		}
		b.evMu.Unlock()
		time.Sleep(10 * time.Millisecond)
	}
	b.t.Fatalf("event %s did not arrive", what)
	return path.Event{}
}

func (b *bench) opened(conn path.ConnID) *path.ConnOpened {
	b.t.Helper()
	return b.waitEvent(fmt.Sprintf("ConnOpened(%d)", conn), func(ev path.Event) bool {
		return ev.ConnOpened != nil && ev.ConnOpened.Conn == conn
	}).ConnOpened
}

// lastConnID returns the ConnID of the last decided connection.
func (b *bench) lastConnID() path.ConnID {
	b.dec.mu.Lock()
	defer b.dec.mu.Unlock()
	return b.dec.metas[len(b.dec.metas)-1].Conn
}

// dial opens an application connection through the engine's SOCKS5 inbound
// to the echo server and checks one round trip. It returns the conn and the
// engine's ConnID.
func (b *bench) dial() (net.Conn, path.ConnID) {
	b.t.Helper()
	c, err := socks5Dial(b.eng.ProxyAddr(), b.echo)
	if err != nil {
		b.t.Fatal(err)
	}
	b.t.Cleanup(func() { _ = c.Close() })
	if err := roundTrip(c); err != nil {
		b.t.Fatalf("round trip: %v", err)
	}
	return c, b.lastConnID()
}

func socks5Dial(proxy, target string) (net.Conn, error) {
	c, err := net.DialTimeout("tcp", proxy, 2*time.Second)
	if err != nil {
		return nil, err
	}
	host, portStr, _ := net.SplitHostPort(target)
	port, _ := strconv.Atoi(portStr)
	ip := net.ParseIP(host).To4()
	req := []byte{5, 1, 0, 5, 1, 0, 1}
	req = append(req, ip...)
	req = binary.BigEndian.AppendUint16(req, uint16(port)) //nolint:gosec // port from a listener
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := c.Write(req); err != nil {
		_ = c.Close()
		return nil, err
	}
	resp := make([]byte, 12)
	if _, err := io.ReadFull(c, resp); err != nil {
		_ = c.Close()
		return nil, fmt.Errorf("socks reply: %w", err)
	}
	if resp[3] != 0 {
		_ = c.Close()
		return nil, fmt.Errorf("socks connect failed: %d", resp[3])
	}
	_ = c.SetDeadline(time.Time{})
	return c, nil
}

func roundTrip(c net.Conn) error {
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	defer func() { _ = c.SetDeadline(time.Time{}) }()
	msg := []byte("ping")
	if _, err := c.Write(msg); err != nil {
		return err
	}
	got := make([]byte, len(msg))
	if _, err := io.ReadFull(c, got); err != nil {
		return err
	}
	if !bytes.Equal(got, msg) {
		return fmt.Errorf("echo mismatch: %q", got)
	}
	return nil
}

// waitClosed checks that the application side ends within limit.
func waitClosed(t *testing.T, c net.Conn, limit time.Duration) time.Duration {
	t.Helper()
	start := time.Now()
	_ = c.SetReadDeadline(time.Now().Add(limit))
	_, err := c.Read(make([]byte, 1))
	var ne net.Error
	if err == nil || (errors.As(err, &ne) && ne.Timeout()) {
		t.Fatalf("connection still open after %v (err=%v)", limit, err)
	}
	return time.Since(start)
}

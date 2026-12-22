package engine

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"meshvpn.local/core/path"
)

type adapterOutboundStub struct {
	started  chan struct{}
	canceled chan struct{}
}

func (s adapterOutboundStub) Type() string           { return "stub" }
func (s adapterOutboundStub) Tag() string            { return "stub" }
func (s adapterOutboundStub) Network() []string      { return []string{N.NetworkTCP} }
func (s adapterOutboundStub) Dependencies() []string { return nil }
func (s adapterOutboundStub) DialContext(ctx context.Context, _ string, _ M.Socksaddr) (net.Conn, error) {
	close(s.started)
	<-ctx.Done()
	close(s.canceled)
	return nil, ctx.Err()
}
func (s adapterOutboundStub) ListenPacket(context.Context, M.Socksaddr) (net.PacketConn, error) {
	return nil, errors.New("unsupported")
}

func newEmptyScope(m *meshOutbound) *adapter.Scope {
	return adapter.NewScope(m.ctx, m.logger)
}

type spyConn struct {
	net.Conn
	closed atomic.Bool
}

func newSpyConn() *spyConn {
	c1, c2 := net.Pipe()
	_ = c2.Close()
	return &spyConn{Conn: c1}
}

func (c *spyConn) Close() error {
	c.closed.Store(true)
	return c.Conn.Close()
}

type blockingDialer struct {
	started chan struct{}
	release chan struct{}
	conn    net.Conn
	err     error
}

func (d *blockingDialer) DialContext(_ context.Context, _ string, _ M.Socksaddr) (net.Conn, error) {
	if d.started != nil {
		select {
		case <-d.started:
		default:
			close(d.started)
		}
	}
	if d.release != nil {
		<-d.release
	}
	return d.conn, d.err
}

func (d *blockingDialer) ListenPacket(context.Context, M.Socksaddr) (net.PacketConn, error) {
	return nil, errors.New("unsupported")
}

var _ N.Dialer = (*blockingDialer)(nil)

type noopDecider struct{}

func (noopDecider) Route(path.ConnMeta) path.Decision {
	return path.Decision{Reject: true, Reason: path.ReasonNoPath}
}

// TestPutProbeConnClosesReplacedWhenDropping reproduces the FD leak in
// putProbeConn: when a path already holds a pooled probeConn and the last
// application connection closes (or the path is removed), a second
// putProbeConn overwrote old with c and never closed the first connection.
func TestPutProbeConnClosesReplacedWhenDropping(t *testing.T) {
	p := &meshPath{
		id:      "A",
		sockets: map[path.SocketID]*socketConn{},
		conns:   map[path.ConnID]*trackedConn{},
	}
	c1, c2 := newSpyConn(), newSpyConn()
	pc1 := &probeConn{conn: c1}
	pc2 := &probeConn{conn: c2}

	// Pool pc1 while the path carries an active connection.
	p.conns[1] = &trackedConn{}
	p.putProbeConn(pc1)
	if c1.closed.Load() {
		t.Fatal("pc1 closed while path carries a connection")
	}

	// Normal close drops the last app connection, leaving pc1 pooled.
	delete(p.conns, 1)

	// A concurrent probe completes and tries to pool pc2. Both pc1 and pc2
	// must be closed.
	p.putProbeConn(pc2)
	if !c1.closed.Load() {
		t.Error("previously pooled pc1 leaked (not closed)")
	}
	if !c2.closed.Load() {
		t.Error("rejected pc2 leaked (not closed)")
	}
	if p.probeConn != nil {
		t.Error("probeConn still set on idle non-warm path")
	}
}

// TestProbeConnExpiresAfterWallClockSleepJump verifies that both
// takeProbeConn and expireProbeConn drop a pooled connection whose wall-clock
// age exceeds idle even when monotonic time has barely moved (OS suspend).
func TestProbeConnExpiresAfterWallClockSleepJump(t *testing.T) {
	now := time.Now()
	p := &meshPath{
		id:      "A",
		sockets: map[path.SocketID]*socketConn{},
		conns:   map[path.ConnID]*trackedConn{},
	}

	c1 := newSpyConn()
	p.probeConn = &probeConn{conn: c1, used: now, usedWall: now.Round(0).Add(-2 * time.Minute)}
	if got := p.takeProbeConn(30 * time.Second); got != nil {
		got.close()
		t.Fatal("takeProbeConn reused stale connection after wall-clock jump")
	}
	if !c1.closed.Load() {
		t.Error("takeProbeConn did not close expired connection")
	}

	c2 := newSpyConn()
	p.probeConn = &probeConn{conn: c2, used: now, usedWall: now.Round(0).Add(-2 * time.Minute)}
	p.expireProbeConn(30 * time.Second)
	if !c2.closed.Load() || p.probeConn != nil {
		t.Error("expireProbeConn did not close expired connection after wall-clock jump")
	}
}

// TestSocketDialerClosesAfterRemovalOrDialRecordClose reproduces socket leaks
// in socketDialer.DialContext when a path is removed during an in-flight dial
// or when dialRecord.closeAll already ran before the root socket finished.
func TestSocketDialerClosesAfterRemovalOrDialRecordClose(t *testing.T) {
	e := &Engine{events: make(chan path.Event, 16)}

	// Case 1: path removed while base.DialContext was in flight.
	p := &meshPath{
		id:      "A",
		sockets: map[path.SocketID]*socketConn{},
		conns:   map[path.ConnID]*trackedConn{},
		removed: true,
	}
	c1 := newSpyConn()
	d1 := &socketDialer{
		tag:  "mesh/A/socket",
		path: p,
		base: &blockingDialer{conn: c1},
		e:    e,
	}
	got, err := d1.DialContext(context.Background(), N.NetworkTCP, M.ParseSocksaddr("127.0.0.1:80"))
	if err == nil || got != nil {
		if got != nil {
			_ = got.Close()
		}
		t.Fatalf("dial on removed path succeeded: conn=%v err=%v", got, err)
	}
	if !c1.closed.Load() {
		t.Error("socket returned on removed path was not closed")
	}
	if len(p.sockets) != 0 {
		t.Errorf("removed path leaked %d sockets in p.sockets", len(p.sockets))
	}

	// Case 2: dialRecord.closeAll ran before socketDialer called rec.add.
	p2 := &meshPath{
		id:      "B",
		sockets: map[path.SocketID]*socketConn{},
		conns:   map[path.ConnID]*trackedConn{},
	}
	c2 := newSpyConn()
	d2 := &socketDialer{
		tag:  "mesh/B/socket",
		path: p2,
		base: &blockingDialer{conn: c2},
		e:    e,
	}
	rec := &dialRecord{}
	rec.closeAll()
	got, err = d2.DialContext(withDialRecord(context.Background(), rec), N.NetworkTCP, M.ParseSocksaddr("127.0.0.1:80"))
	if err == nil || got != nil {
		if got != nil {
			_ = got.Close()
		}
		t.Fatalf("dial after dialRecord.closeAll succeeded: conn=%v err=%v", got, err)
	}
	if !c2.closed.Load() {
		t.Error("socket created after dialRecord.closeAll was not closed")
	}
	if len(p2.sockets) != 0 {
		t.Errorf("path leaked %d sockets in p.sockets after dialRecord.closeAll", len(p2.sockets))
	}
}

// TestTrackEmitsConnOpenedBeforeConnClosed reproduces the event-ordering race
// between track and connClosed where ConnClosed can be enqueued before
// ConnOpened, permanently leaking the connection in the agent/kernel.
func TestTrackEmitsConnOpenedBeforeConnClosed(t *testing.T) {
	for range 20000 {
		e := &Engine{events: make(chan path.Event, 16)}
		m := &meshOutbound{
			e:     e,
			paths: map[path.PathID]*meshPath{},
			conns: map[path.ConnID]*trackedConn{},
		}
		p := &meshPath{
			id:      "A",
			sockets: map[path.SocketID]*socketConn{},
			conns:   map[path.ConnID]*trackedConn{},
		}
		m.paths["A"] = p

		id := path.ConnID(1)
		start := make(chan struct{})
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			<-start
			m.track(id, dialResult{path: "A", p: p, conn: newSpyConn(), rec: &dialRecord{}}, false)
		}()
		go func() {
			defer wg.Done()
			close(start)
			for {
				p.mu.Lock()
				n := len(p.conns)
				p.mu.Unlock()
				if n > 0 {
					break
				}
				runtime.Gosched()
			}
			m.closePathConns(p, path.ReasonPathsChanged)
		}()
		wg.Wait()
		// Ensure closed even if closePathConns ran before track inserted.
		m.closePathConns(p, path.ReasonPathsChanged)
		close(e.events)

		var sawOpened, sawClosed bool
		for ev := range e.events {
			if ev.ConnOpened != nil && ev.ConnOpened.Conn == id {
				sawOpened = true
			}
			if ev.ConnClosed != nil && ev.ConnClosed.Conn == id {
				if !sawOpened {
					t.Fatal("ConnClosed emitted before ConnOpened")
				}
				sawClosed = true
			}
		}
		if !sawOpened || !sawClosed {
			t.Fatalf("missing events: opened=%v closed=%v", sawOpened, sawClosed)
		}
	}
}

// TestEngineShutdownCancelsInFlightProbeAndRejectsNew reproduces the probe
// goroutine leak and stale path state after Engine.Shutdown().
func TestEngineShutdownCancelsInFlightProbeAndRejectsNew(t *testing.T) {
	eng, err := New(Config{
		Decider:     noopDecider{},
		Resolver:    func(path.PathSpec) ([]json.RawMessage, error) { return nil, nil },
		ProbeTarget: "127.0.0.1:1",
		LogLevel:    "error",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := eng.Start(); err != nil {
		t.Fatal(err)
	}

	// Install a path with a blackholed hop that blocks until context cancel.
	started := make(chan struct{})
	canceled := make(chan struct{})
	eng.mesh.mu.Lock()
	eng.mesh.paths["A"] = &meshPath{
		id:      "A",
		hops:    []adapter.Outbound{adapterOutboundStub{started: started, canceled: canceled}},
		scope:   newEmptyScope(eng.mesh),
		sockets: map[path.SocketID]*socketConn{},
		conns:   map[path.ConnID]*trackedConn{},
	}
	eng.mesh.mu.Unlock()

	if _, err := eng.Probe(context.Background(), "A", path.ProbeSpec{
		ID:           1,
		Kind:         path.ProbeLight,
		Timeout:      10 * time.Second,
		NewHandshake: true,
	}); err != nil {
		t.Fatal(err)
	}
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("probe did not start")
	}

	done := make(chan error, 1)
	go func() {
		done <- eng.Shutdown()
	}()
	select {
	case <-canceled:
	case <-time.After(500 * time.Millisecond):
		t.Fatal("in-flight probe context was not canceled by Shutdown")
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Shutdown: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("Shutdown did not finish promptly")
	}

	if _, err := eng.Probe(context.Background(), "A", path.ProbeSpec{ID: 2, Kind: path.ProbeLight}); err == nil {
		t.Fatal("Probe succeeded after Shutdown")
	}
	if err := eng.EnsurePaths(context.Background(), []path.PathSpec{{ID: "B"}}); err == nil {
		t.Fatal("EnsurePaths succeeded after Shutdown")
	}
}

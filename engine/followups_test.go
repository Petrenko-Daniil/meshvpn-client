package engine_test

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net"
	"sort"
	"sync"
	"testing"
	"time"

	"meshvpn.local/client/agent"
	"meshvpn.local/client/engine"
	"meshvpn.local/core/path"
)

// pausedEventsDP wraps *engine.Engine and gates delivery on Events() while
// exposing Dropped() and LiveConns() so tests can force an event-buffer
// overflow deterministically.
type pausedEventsDP struct {
	*engine.Engine
	events chan path.Event

	mu     sync.Mutex
	paused bool
	cond   *sync.Cond
	stop   chan struct{}
	done   chan struct{}
}

func newPausedEventsDP(eng *engine.Engine) *pausedEventsDP {
	p := &pausedEventsDP{
		Engine: eng,
		events: make(chan path.Event, 64),
		stop:   make(chan struct{}),
		done:   make(chan struct{}),
	}
	p.cond = sync.NewCond(&p.mu)
	go p.pump()
	return p
}

func (p *pausedEventsDP) pump() {
	defer close(p.done)
	defer close(p.events)
	src := p.Engine.Events()
	for {
		p.mu.Lock()
		for p.paused {
			p.cond.Wait()
		}
		p.mu.Unlock()
		select {
		case <-p.stop:
			return
		case ev, ok := <-src:
			if !ok {
				return
			}
			select {
			case p.events <- ev:
			case <-p.stop:
				return
			}
		}
	}
}

func (p *pausedEventsDP) Events() <-chan path.Event { return p.events }

func (p *pausedEventsDP) setPaused(v bool) {
	p.mu.Lock()
	p.paused = v
	p.cond.Broadcast()
	p.mu.Unlock()
}

func (p *pausedEventsDP) close() {
	close(p.stop)
	p.setPaused(false)
	<-p.done
}

func TestEventBufferOverflowResyncsAgentConns(t *testing.T) {
	hop := newSocksHop(t)
	echo := echoServer(t)
	probeSrv := probeServer(t)

	cands := []path.Candidate{{
		Spec:  path.PathSpec{ID: "A", Hops: []path.Hop{{Node: "n1", Transport: "socks"}}, CarryUDP: true},
		Prior: 50 * time.Millisecond,
	}}
	kc := path.DefaultConfig()
	kc.TickInterval = 20 * time.Millisecond
	a := agent.New(agent.Config{Kernel: &kc, TickInterval: kc.TickInterval}, cands)

	eng, err := engine.New(engine.Config{
		Decider: a.Decider(),
		Resolver: func(path.PathSpec) ([]json.RawMessage, error) {
			return []json.RawMessage{json.RawMessage(fmt.Sprintf(
				`{"type":"socks","tag":"x","server":"127.0.0.1","server_port":%d,"version":"5"}`, hop.port()))}, nil
		},
		ProbeTarget:    probeSrv.Listener.Addr().String(),
		DialTimeout:    2 * time.Second,
		SampleInterval: 5 * time.Millisecond,
		EventBuffer:    1,
		LogLevel:       "error",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := eng.Start(); err != nil {
		t.Fatal(err)
	}
	dp := newPausedEventsDP(eng)
	if err := a.Start(dp); err != nil {
		dp.close()
		_ = eng.Shutdown()
		t.Fatal(err)
	}
	t.Cleanup(func() {
		a.Stop()
		_ = eng.Shutdown()
		dp.close()
	})

	c1, err := socks5Dial(eng.ProxyAddr(), echo)
	if err != nil {
		t.Fatal(err)
	}
	if err := roundTrip(c1); err != nil {
		t.Fatal(err)
	}
	c2, err := socks5Dial(eng.ProxyAddr(), echo)
	if err != nil {
		t.Fatal(err)
	}
	if err := roundTrip(c2); err != nil {
		t.Fatal(err)
	}

	pathConns := func() int {
		for _, in := range a.Snapshot().Paths {
			if in.Path == "A" {
				return in.Conns
			}
		}
		return -1
	}

	deadline := time.Now().Add(5 * time.Second)
	for pathConns() != 2 {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for 2 tracked conns, got %d", pathConns())
		}
		time.Sleep(10 * time.Millisecond)
	}

	// Pause event delivery to the agent until SampleInterval overflows the
	// 1-slot engine buffer, then close both app connections so their ConnClosed
	// events are dropped on overflow.
	dp.setPaused(true)
	deadline = time.Now().Add(5 * time.Second)
	for eng.Dropped() == 0 {
		if time.Now().After(deadline) {
			t.Fatal("timed out waiting for engine event buffer overflow")
		}
		time.Sleep(5 * time.Millisecond)
	}
	beforeCloseDrop := eng.Dropped()
	_ = c1.Close()
	_ = c2.Close()

	deadline = time.Now().Add(5 * time.Second)
	for len(eng.LiveConns()) != 0 {
		if time.Now().After(deadline) {
			t.Fatalf("engine still reports live conns: %v", eng.LiveConns())
		}
		time.Sleep(5 * time.Millisecond)
	}
	if eng.Dropped() <= beforeCloseDrop {
		t.Logf("note: dropped count stayed %d (buffer already full before close)", eng.Dropped())
	}

	dp.setPaused(false)
	deadline = time.Now().Add(5 * time.Second)
	for pathConns() != 0 {
		if time.Now().After(deadline) {
			t.Fatalf("agent leaked tracking state after overflow: Conns=%d (dropped=%d)", pathConns(), eng.Dropped())
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestStalledShortRequestClosedWithinTarget(t *testing.T) {
	hops := map[path.PathID]*socksHop{
		"A": newSocksHop(t),
		"B": newSocksHop(t),
	}
	echo := echoServer(t)
	probeSrv := probeServer(t)

	cands := []path.Candidate{
		{Spec: path.PathSpec{ID: "A", Hops: []path.Hop{{Node: "n1", Transport: "socks"}}, CarryUDP: true}, Prior: 50 * time.Millisecond},
		{Spec: path.PathSpec{ID: "B", Hops: []path.Hop{{Node: "n2", Transport: "socks"}}, CarryUDP: true}, Prior: 100 * time.Millisecond},
	}
	kc := path.DefaultConfig()
	a := agent.New(agent.Config{
		Kernel: &kc,
		OnTransition: func(tr path.Transition) {
			t.Logf("transition %s %v->%v (%s) %s", tr.Path, tr.From, tr.To, tr.Reason, tr.Detail)
		},
		OnAction: func(act path.Action) {
			t.Logf("action kind=%d path=%s conn=%d reason=%s", act.Kind, act.Path, act.Conn, act.Reason)
		},
	}, cands)

	eng, err := engine.New(engine.Config{
		Decider: a.Decider(),
		Resolver: func(s path.PathSpec) ([]json.RawMessage, error) {
			h := hops[s.ID]
			return []json.RawMessage{json.RawMessage(fmt.Sprintf(
				`{"type":"socks","tag":"x","server":"127.0.0.1","server_port":%d,"version":"5"}`, h.port()))}, nil
		},
		ProbeTarget:    probeSrv.Listener.Addr().String(),
		DialTimeout:    kc.DialTimeout,
		SampleInterval: kc.SampleInterval,
		ProbeConnIdle:  kc.ProbeConnIdle,
		LogLevel:       "error",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := eng.Start(); err != nil {
		t.Fatal(err)
	}
	if err := a.Start(eng); err != nil {
		_ = eng.Shutdown()
		t.Fatal(err)
	}
	t.Cleanup(func() {
		a.Stop()
		_ = eng.Shutdown()
	})

	// Wait until both paths are verified, and determine which path is primary
	// (on loopback RTTs are sub-millisecond so either A or B can win verify).
	deadline := time.Now().Add(5 * time.Second)
	for {
		verified := 0
		for _, in := range a.Snapshot().Paths {
			if in.Verified {
				verified++
			}
		}
		if verified == 2 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("paths not verified in time: %+v", a.Snapshot().Paths)
		}
		time.Sleep(15 * time.Millisecond)
	}

	silentLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = silentLn.Close() })
	var silentAccepted []net.Conn
	var silentMu sync.Mutex
	go func() {
		for {
			sc, err := silentLn.Accept()
			if err != nil {
				return
			}
			silentMu.Lock()
			silentAccepted = append(silentAccepted, sc)
			silentMu.Unlock()
			go func() { _, _ = io.Copy(io.Discard, sc) }()
		}
	}()
	t.Cleanup(func() {
		silentMu.Lock()
		for _, sc := range silentAccepted {
			_ = sc.Close()
		}
		silentMu.Unlock()
	})

	reqConn, err := socks5Dial(eng.ProxyAddr(), silentLn.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = reqConn.Close() })

	// Identify which path carried reqConn and freeze that path.
	var victim path.PathID
	deadline = time.Now().Add(5 * time.Second)
	for victim == "" {
		for _, in := range a.Snapshot().Paths {
			if in.Conns > 0 {
				victim = in.Path
				break
			}
		}
		if victim == "" {
			if time.Now().After(deadline) {
				t.Fatalf("reqConn not tracked on any path: %+v", a.Snapshot().Paths)
			}
			time.Sleep(10 * time.Millisecond)
		}
	}
	hops[victim].blackhole.Store(true)

	stuckAt := time.Now()
	if _, err := reqConn.Write([]byte("GET / HTTP/1.1\r\nHost: example.org\r\n\r\n")); err != nil {
		t.Fatal(err)
	}
	hang := waitClosed(t, reqConn, 5*time.Second)
	t.Logf("stalled short request on %s closed in %v (since write: %v)", victim, hang, time.Since(stuckAt))
	if hang > 3*time.Second {
		t.Fatalf("stalled short request took %v > 3s target", hang)
	}

	// Subsequent short request succeeds on the backup path.
	c2, err := socks5Dial(eng.ProxyAddr(), echo)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c2.Close() }()
	if err := roundTrip(c2); err != nil {
		t.Fatalf("post-failover roundTrip: %v", err)
	}
}

// TestStalledShortRequestIPBlockRecover repeats the ip-block-then-recover
// scenario from TestStalledShortRequestClosedWithinTarget across many
// isolated runs (two fake SOCKS "server" hops, one blackholed mid-flight to
// emulate a censor dropping/ignoring the connection, then a follow-up short
// request that must succeed on the surviving hop) and checks the aggregate
// p95/max stall-to-close latency against the field target carried on
// meshvpn#11 ("Stalled short request is closed at p95 4s / max 5.3s vs
// target 3/5s"): p95 <= 3s, max <= 5s (docs/CLIENT.md §"Freeze & interrupt
// handling").
func TestStalledShortRequestIPBlockRecover(t *testing.T) {
	const runs = 10
	hangs := make([]time.Duration, 0, runs)

	for i := 0; i < runs; i++ {
		t.Run(fmt.Sprintf("run%d", i), func(t *testing.T) {
			hangs = append(hangs, runStalledShortRequestIPBlockRecoverOnce(t))
		})
	}

	if t.Failed() {
		return
	}

	sorted := append([]time.Duration(nil), hangs...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i] < sorted[j] })
	maxHang := sorted[len(sorted)-1]
	// p95 over N=10..: ceil(0.95*N)-th smallest value (1-indexed).
	p95idx := int(math.Ceil(0.95*float64(len(sorted)))) - 1
	if p95idx < 0 {
		p95idx = 0
	}
	if p95idx >= len(sorted) {
		p95idx = len(sorted) - 1
	}
	p95 := sorted[p95idx]

	t.Logf("ip-block/recover stall-to-close over %d runs: %v", len(sorted), sorted)
	t.Logf("p95=%v max=%v (target: p95<=3s, max<=5s)", p95, maxHang)

	if maxHang > 5*time.Second {
		t.Errorf("max stall-to-close %v > 5s target over %d runs: %v", maxHang, len(sorted), sorted)
	}
	if p95 > 3*time.Second {
		t.Errorf("p95 stall-to-close %v > 3s target over %d runs: %v", p95, len(sorted), sorted)
	}
}

// runStalledShortRequestIPBlockRecoverOnce runs one instance of the
// ip-block-then-recover scenario and returns how long the stalled short
// request took to close after it was written. It fails the (sub)test if
// setup doesn't converge or the follow-up request on the surviving path
// doesn't succeed.
func runStalledShortRequestIPBlockRecoverOnce(t *testing.T) time.Duration {
	t.Helper()
	hops := map[path.PathID]*socksHop{
		"A": newSocksHop(t),
		"B": newSocksHop(t),
	}
	echo := echoServer(t)
	probeSrv := probeServer(t)

	cands := []path.Candidate{
		{Spec: path.PathSpec{ID: "A", Hops: []path.Hop{{Node: "n1", Transport: "socks"}}, CarryUDP: true}, Prior: 50 * time.Millisecond},
		{Spec: path.PathSpec{ID: "B", Hops: []path.Hop{{Node: "n2", Transport: "socks"}}, CarryUDP: true}, Prior: 100 * time.Millisecond},
	}
	kc := path.DefaultConfig()
	a := agent.New(agent.Config{Kernel: &kc}, cands)

	eng, err := engine.New(engine.Config{
		Decider: a.Decider(),
		Resolver: func(s path.PathSpec) ([]json.RawMessage, error) {
			h := hops[s.ID]
			return []json.RawMessage{json.RawMessage(fmt.Sprintf(
				`{"type":"socks","tag":"x","server":"127.0.0.1","server_port":%d,"version":"5"}`, h.port()))}, nil
		},
		ProbeTarget:    probeSrv.Listener.Addr().String(),
		DialTimeout:    kc.DialTimeout,
		SampleInterval: kc.SampleInterval,
		ProbeConnIdle:  kc.ProbeConnIdle,
		LogLevel:       "error",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := eng.Start(); err != nil {
		t.Fatal(err)
	}
	if err := a.Start(eng); err != nil {
		_ = eng.Shutdown()
		t.Fatal(err)
	}
	t.Cleanup(func() {
		a.Stop()
		_ = eng.Shutdown()
	})

	// Wait until both paths are verified, and determine which path is primary
	// (on loopback RTTs are sub-millisecond so either A or B can win verify).
	deadline := time.Now().Add(5 * time.Second)
	for {
		verified := 0
		for _, in := range a.Snapshot().Paths {
			if in.Verified {
				verified++
			}
		}
		if verified == 2 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("paths not verified in time: %+v", a.Snapshot().Paths)
		}
		time.Sleep(15 * time.Millisecond)
	}

	silentLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = silentLn.Close() })
	var silentAccepted []net.Conn
	var silentMu sync.Mutex
	go func() {
		for {
			sc, err := silentLn.Accept()
			if err != nil {
				return
			}
			silentMu.Lock()
			silentAccepted = append(silentAccepted, sc)
			silentMu.Unlock()
			go func() { _, _ = io.Copy(io.Discard, sc) }()
		}
	}()
	t.Cleanup(func() {
		silentMu.Lock()
		for _, sc := range silentAccepted {
			_ = sc.Close()
		}
		silentMu.Unlock()
	})

	reqConn, err := socks5Dial(eng.ProxyAddr(), silentLn.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = reqConn.Close() })

	// Identify which path carried reqConn, then ip-block it (the hop keeps
	// accepting TCP but never answers again, as a censor dropping/ignoring
	// the connection would).
	var victim path.PathID
	deadline = time.Now().Add(5 * time.Second)
	for victim == "" {
		for _, in := range a.Snapshot().Paths {
			if in.Conns > 0 {
				victim = in.Path
				break
			}
		}
		if victim == "" {
			if time.Now().After(deadline) {
				t.Fatalf("reqConn not tracked on any path: %+v", a.Snapshot().Paths)
			}
			time.Sleep(10 * time.Millisecond)
		}
	}
	hops[victim].blackhole.Store(true)

	stuckAt := time.Now()
	if _, err := reqConn.Write([]byte("GET / HTTP/1.1\r\nHost: example.org\r\n\r\n")); err != nil {
		t.Fatal(err)
	}
	hang := waitClosed(t, reqConn, 6*time.Second)
	t.Logf("stalled short request on %s closed in %v (since write: %v)", victim, hang, time.Since(stuckAt))

	// Recover: a subsequent short request must succeed on the surviving path.
	c2, err := socks5Dial(eng.ProxyAddr(), echo)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c2.Close() }()
	if err := roundTrip(c2); err != nil {
		t.Fatalf("post-failover roundTrip: %v", err)
	}
	return hang
}

func TestNormalCloseOnSocksCleansLiveConns(t *testing.T) {
	b := newBench(t, "A")
	c, id := b.dial()
	if got := b.eng.LiveConns(); len(got) != 1 || got[0] != id {
		t.Fatalf("LiveConns = %v, want [%d]", got, id)
	}
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	b.waitEvent("ConnClosed", func(ev path.Event) bool {
		return ev.ConnClosed != nil && ev.ConnClosed.Conn == id
	})
	if got := b.eng.LiveConns(); len(got) != 0 {
		t.Fatalf("LiveConns after Close = %v, want empty", got)
	}
	// ClosePath must not fail or keep anything behind.
	if err := b.eng.ClosePath("A", path.ReasonClosed); err != nil {
		t.Fatal(err)
	}
	_ = context.Background()
}

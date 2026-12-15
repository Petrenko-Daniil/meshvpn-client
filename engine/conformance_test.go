package engine_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"testing"
	"time"

	"meshvpn.local/client/engine"
	"meshvpn.local/core/path"
)

// Conformance tests for contract C10 (CLIENT.md §3.4) on a pure-Go
// loopback: every path is one SOCKS5 hop served by the test.

func TestNewConnectionsFollowDecision(t *testing.T) {
	b := newBench(t, "A", "B")
	_, c1 := b.dial()
	b.dec.set(path.Decision{Path: "B", Reason: path.ReasonUpgrade})
	_, c2 := b.dial()
	if got := b.opened(c1).Path; got != "A" {
		t.Errorf("first conn on %s, want A", got)
	}
	if got := b.opened(c2).Path; got != "B" {
		t.Errorf("second conn on %s, want B", got)
	}
	if a, bb := b.hops["A"].accepted.Load(), b.hops["B"].accepted.Load(); a != 1 || bb != 1 {
		t.Errorf("hop connections A=%d B=%d, want 1 and 1", a, bb)
	}
}

func TestCloseEndsAppSide(t *testing.T) {
	b := newBench(t, "A")
	c, id := b.dial()
	if err := b.eng.CloseConn(id, path.ReasonStall); err != nil {
		t.Fatal(err)
	}
	took := waitClosed(t, c, time.Second)
	t.Logf("app side ended %v after Close", took)
	ev := b.waitEvent("ConnClosed", func(ev path.Event) bool { return ev.ConnClosed != nil && ev.ConnClosed.Conn == id })
	if ev.ConnClosed.Reason != path.ReasonStall || ev.ConnClosed.Path != "A" {
		t.Errorf("ConnClosed = %+v", *ev.ConnClosed)
	}
}

func TestClosePathClosesOnlyThatPath(t *testing.T) {
	b := newBench(t, "A", "B")
	a1, _ := b.dial()
	a2, _ := b.dial()
	b.dec.set(path.Decision{Path: "B"})
	bc, _ := b.dial()
	if err := b.eng.ClosePath("A", path.ReasonProbeFailed); err != nil {
		t.Fatal(err)
	}
	waitClosed(t, a1, time.Second)
	waitClosed(t, a2, time.Second)
	if err := roundTrip(bc); err != nil {
		t.Errorf("conn on B broken by ClosePath(A): %v", err)
	}
}

func TestEnsurePathsKeepsConnsOnKeptPaths(t *testing.T) {
	b := newBench(t, "A", "B")
	ac, _ := b.dial()
	b.dec.set(path.Decision{Path: "B"})
	bc, bid := b.dial()
	b.hops["C"] = newSocksHop(t)
	if err := b.eng.EnsurePaths(context.Background(), specs("A", "C")); err != nil {
		t.Fatal(err)
	}
	// Idempotent: the same set again changes nothing.
	if err := b.eng.EnsurePaths(context.Background(), specs("A", "C")); err != nil {
		t.Fatal(err)
	}
	if err := roundTrip(ac); err != nil {
		t.Errorf("conn on kept path A broken: %v", err)
	}
	waitClosed(t, bc, time.Second)
	ev := b.waitEvent("ConnClosed(B)", func(ev path.Event) bool { return ev.ConnClosed != nil && ev.ConnClosed.Conn == bid })
	if ev.ConnClosed.Reason != path.ReasonPathsChanged {
		t.Errorf("reason %q, want %q", ev.ConnClosed.Reason, path.ReasonPathsChanged)
	}
	b.dec.set(path.Decision{Path: "C"})
	_, cid := b.dial()
	if got := b.opened(cid).Path; got != "C" {
		t.Errorf("new conn on %s, want C", got)
	}
}

func TestMigrateUnsupported(t *testing.T) {
	b := newBench(t, "A", "B")
	_, id := b.dial()
	if err := b.eng.Migrate(id, "B"); !errors.Is(err, path.ErrUnsupported) {
		t.Fatalf("Migrate = %v, want ErrUnsupported", err)
	}
}

func TestProbeResults(t *testing.T) {
	b := newBench(t, "A", "X")
	b.hops["X"].blackhole.Store(true)
	ctx := context.Background()
	light, err := b.eng.Probe(ctx, "A", path.ProbeSpec{ID: 7001, Kind: path.ProbeLight, Timeout: 2 * time.Second, NewHandshake: true})
	if err != nil {
		t.Fatal(err)
	}
	if light != 7001 {
		t.Fatalf("Probe returned id %d, want the kernel's id 7001 (C10)", light)
	}
	deep, err := b.eng.Probe(ctx, "A", path.ProbeSpec{Kind: path.ProbeDeep, Timeout: 2 * time.Second, DeepBytes: 100000, NewHandshake: true})
	if err != nil {
		t.Fatal(err)
	}
	dead, err := b.eng.Probe(ctx, "X", path.ProbeSpec{Kind: path.ProbeLight, Timeout: 300 * time.Millisecond, NewHandshake: true})
	if err != nil {
		t.Fatal(err)
	}
	result := func(id path.ProbeID) *path.ProbeResult {
		return b.waitEvent("ProbeResult", func(ev path.Event) bool {
			return ev.ProbeResult != nil && ev.ProbeResult.Probe == id
		}).ProbeResult
	}
	if r := result(light); !r.OK || r.Kind != path.ProbeLight || r.RTT <= 0 {
		t.Errorf("light probe: %+v", *r)
	}
	if r := result(deep); !r.OK || r.Bytes < 100000 || r.Kind != path.ProbeDeep {
		t.Errorf("deep probe: %+v", *r)
	}
	start := time.Now()
	if r := result(dead); r.OK || r.Cause == "" || r.Path != "X" {
		t.Errorf("probe of blackholed path: %+v", *r)
	}
	if took := time.Since(start); took > 2*time.Second {
		t.Errorf("probe timeout not honoured: %v", took)
	}
	if _, err := b.eng.Probe(ctx, "nope", path.ProbeSpec{}); err == nil {
		t.Error("probe of unknown path accepted")
	}
}

func TestHedgedDialWinsWhenPrimaryBlackholes(t *testing.T) {
	b := newBench(t, "A", "B")
	b.hops["A"].blackhole.Store(true)
	b.dec.set(path.Decision{Path: "A", Backup: "B", HedgeDelay: 100 * time.Millisecond, Reason: path.ReasonPrimary})
	start := time.Now()
	_, id := b.dial()
	took := time.Since(start)
	op := b.opened(id)
	if op.Path != "B" || !op.Hedged {
		t.Errorf("ConnOpened = %+v, want hedged on B", *op)
	}
	if took > time.Second {
		t.Errorf("hedged dial took %v, want ≤ 1 s", took)
	}
}

func TestSamplesAndSocketInfo(t *testing.T) {
	b := newBench(t, "A")
	_, id := b.dial()
	ev := b.waitEvent("ConnSample", func(ev path.Event) bool {
		return ev.ConnSample != nil && ev.ConnSample.Conn == id && ev.ConnSample.RxBytes > 0
	})
	if ev.ConnSample.Path != "A" || ev.ConnSample.TxBytes == 0 {
		t.Errorf("ConnSample = %+v", *ev.ConnSample)
	}
	b.waitEvent("SocketInfo", func(ev path.Event) bool { return ev.SocketInfo != nil && ev.SocketInfo.Path == "A" })
}

func TestDecisionMeta(t *testing.T) {
	b := newBench(t, "A")
	b.dial()
	b.dec.mu.Lock()
	m := b.dec.metas[len(b.dec.metas)-1]
	b.dec.mu.Unlock()
	if m.Network != path.NetTCP || m.Destination != "127.0.0.1" || m.Conn == 0 {
		t.Errorf("ConnMeta = %+v", m)
	}
}

func TestRejectDecision(t *testing.T) {
	b := newBench(t, "A")
	b.dec.set(path.Decision{Reject: true, Reason: path.ReasonNoPath})
	if c, err := socks5Dial(b.eng.ProxyAddr(), b.echo); err == nil {
		if roundTrip(c) == nil {
			t.Error("rejected connection carried data")
		}
		_ = c.Close()
	}
}

func TestEnsurePathsBeforeStart(t *testing.T) {
	hop := newSocksHop(t)
	echo := echoServer(t)
	dec := &switchDecider{d: path.Decision{Path: "A"}}
	eng, err := engine.New(engine.Config{
		Decider: dec,
		Resolver: func(path.PathSpec) ([]json.RawMessage, error) {
			return []json.RawMessage{json.RawMessage(fmt.Sprintf(
				`{"type":"socks","server":"127.0.0.1","server_port":%d,"version":"5"}`, hop.port()))}, nil
		},
		LogLevel: "error",
	})
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for range eng.Events() { //nolint:revive // drain
		}
	}()
	defer func() { _ = eng.Shutdown() }()
	if err := eng.EnsurePaths(context.Background(), specs("A")); err != nil {
		t.Fatal(err)
	}
	if err := eng.Start(); err != nil {
		t.Fatal(err)
	}
	c, err := socks5Dial(eng.ProxyAddr(), echo)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	if err := roundTrip(c); err != nil {
		t.Fatal(err)
	}
}

func TestEnsurePathsRejectsBadSpecs(t *testing.T) {
	b := newBench(t, "A")
	if err := b.eng.EnsurePaths(context.Background(), specs("A", "A")); err == nil {
		t.Error("duplicate path accepted")
	}
	if err := b.eng.EnsurePaths(context.Background(), specs("A", "missing")); err == nil {
		t.Error("unresolvable path accepted")
	}
	// A failed EnsurePaths leaves the previous set in place.
	b.dial()
}

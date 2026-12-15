package agent

import (
	"context"
	"errors"
	"runtime"
	"sync"
	"testing"
	"time"

	"meshvpn.local/core/path"
)

// fakeDP is a scripted dataplane: it records actions and answers probes
// with the configured outcome per path.
type fakeDP struct {
	mu        sync.Mutex
	events    chan path.Event
	ensured   []path.PathSpec
	probes    []path.PathID
	closed    []path.PathID
	probeOK   map[path.PathID]bool
	probeErr  error
	nextProbe path.ProbeID
	closeOnce sync.Once
}

func newFakeDP() *fakeDP {
	return &fakeDP{events: make(chan path.Event, 256), probeOK: map[path.PathID]bool{}}
}

func (f *fakeDP) EnsurePaths(_ context.Context, specs []path.PathSpec) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.ensured = append([]path.PathSpec(nil), specs...)
	return nil
}

func (f *fakeDP) Probe(_ context.Context, id path.PathID, spec path.ProbeSpec) (path.ProbeID, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.probeErr != nil {
		return 0, f.probeErr
	}
	f.nextProbe++
	f.probes = append(f.probes, id)
	ok := f.probeOK[id]
	r := &path.ProbeResult{Probe: f.nextProbe, Path: id, Kind: spec.Kind, OK: ok, RTT: 20 * time.Millisecond}
	if ok {
		r.Bytes = spec.DeepBytes
	} else {
		r.Cause = "timeout"
	}
	f.events <- path.Event{ProbeResult: r}
	return f.nextProbe, nil
}

func (f *fakeDP) CloseConn(path.ConnID, path.ReasonCode) error { return nil }

func (f *fakeDP) ClosePath(id path.PathID, _ path.ReasonCode) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.closed = append(f.closed, id)
	return nil
}

func (f *fakeDP) Migrate(path.ConnID, path.PathID) error { return path.ErrUnsupported }
func (f *fakeDP) Events() <-chan path.Event              { return f.events }
func (f *fakeDP) shutdown()                              { f.closeOnce.Do(func() { close(f.events) }) }

func (f *fakeDP) snapshot() (probes, closed []path.PathID) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]path.PathID(nil), f.probes...), append([]path.PathID(nil), f.closed...)
}

func cands() []path.Candidate {
	mk := func(id path.PathID, node string, prior time.Duration) path.Candidate {
		return path.Candidate{Spec: path.PathSpec{ID: id, Hops: []path.Hop{{Node: node, Transport: "t"}}, CarryUDP: true}, Prior: prior}
	}
	return []path.Candidate{mk("A", "n1", 100*time.Millisecond), mk("B", "n2", 150*time.Millisecond)}
}

func eventually(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func startAgent(t *testing.T, cfg Config) (*Agent, *fakeDP) {
	t.Helper()
	cfg.TickInterval = 10 * time.Millisecond
	a := New(cfg, cands())
	dp := newFakeDP()
	if err := a.Start(dp); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { a.Stop(); dp.shutdown() })
	return a, dp
}

func TestRouteBeforeStartRejects(t *testing.T) {
	a := New(Config{TickInterval: time.Hour}, cands())
	d := a.Decider().Route(path.ConnMeta{Network: "tcp"})
	if !d.Reject || d.Path != "" || d.Reason != path.ReasonNoPath {
		t.Fatalf("before Start: %+v", d)
	}
	dp := newFakeDP()
	if err := a.Start(dp); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { a.Stop(); dp.shutdown() })
	if d := a.Decider().Route(path.ConnMeta{Network: "tcp"}); d.Reject || d.Path == "" {
		t.Fatalf("after Start: %+v", d)
	}
}

func TestStartEnsuresPathsAndVerifies(t *testing.T) {
	a, dp := startAgent(t, Config{})
	dp.mu.Lock()
	n := len(dp.ensured)
	dp.mu.Unlock()
	if n != 2 {
		t.Fatalf("EnsurePaths got %d specs, want 2", n)
	}
	dp.mu.Lock()
	dp.probeOK["A"], dp.probeOK["B"] = true, true
	dp.mu.Unlock()
	eventually(t, "a verify probe", func() bool { p, _ := dp.snapshot(); return len(p) > 0 })
	eventually(t, "a verified path", func() bool {
		for _, in := range a.Snapshot().Paths {
			if in.Verified {
				return true
			}
		}
		return false
	})
	if err := a.Start(dp); err == nil {
		t.Error("second Start succeeded")
	}
}

func TestDialFailuresSwitchPrimary(t *testing.T) {
	var mu sync.Mutex
	var sws []path.Switch
	var trs []path.Transition
	a, dp := startAgent(t, Config{
		OnSwitch:     func(s path.Switch) { mu.Lock(); sws = append(sws, s); mu.Unlock() },
		OnTransition: func(tr path.Transition) { mu.Lock(); trs = append(trs, tr); mu.Unlock() },
	})
	d := a.Decider()
	if got := d.Route(path.ConnMeta{Conn: 1, Network: path.NetTCP, Destination: "example.org"}); got.Path != "A" {
		t.Fatalf("first route %+v, want A", got)
	}
	for c := path.ConnID(1); c <= 2; c++ {
		d.Route(path.ConnMeta{Conn: c, Network: path.NetTCP, Destination: "example.org"})
		dp.events <- path.Event{DialFailed: &path.DialFailed{Conn: c, Path: "A", Cause: "timeout"}}
	}
	eventually(t, "route to B", func() bool {
		return d.Route(path.ConnMeta{Conn: 9, Network: path.NetTCP, Destination: "example.net"}).Path == "B"
	})
	eventually(t, "switch callback", func() bool {
		mu.Lock()
		defer mu.Unlock()
		for _, s := range sws {
			if s.To == "B" {
				return true
			}
		}
		return false
	})
	mu.Lock()
	defer mu.Unlock()
	if len(trs) == 0 {
		t.Error("no transition reported")
	}
	for i := 1; i < len(sws); i++ {
		if sws[i] == sws[i-1] {
			t.Errorf("switch reported twice: %+v", sws[i])
		}
	}
}

func TestProbeStartErrorIsObserved(t *testing.T) {
	a := New(Config{TickInterval: 10 * time.Millisecond}, cands())
	dp := newFakeDP()
	dp.probeErr = errors.New("no probe target")
	if err := a.Start(dp); err != nil {
		t.Fatal(err)
	}
	defer func() { a.Stop(); dp.shutdown() }()
	// The failed start counts as a failed probe: a path leaves healthy
	// instead of waiting for the lost-probe guard (2 × ProbeTimeout).
	eventually(t, "a non-healthy path", func() bool {
		for _, in := range a.Snapshot().Paths {
			if in.State != path.Healthy {
				return true
			}
		}
		return false
	})
}

func TestStopEndsGoroutines(t *testing.T) {
	before := runtime.NumGoroutine()
	for range 3 {
		a := New(Config{TickInterval: time.Millisecond}, cands())
		dp := newFakeDP()
		if err := a.Start(dp); err != nil {
			t.Fatal(err)
		}
		time.Sleep(5 * time.Millisecond)
		a.Stop()
		a.Stop() // idempotent
		dp.shutdown()
	}
	// The event loop also ends on its own when the dataplane closes Events.
	a := New(Config{TickInterval: time.Hour}, cands())
	dp := newFakeDP()
	if err := a.Start(dp); err != nil {
		t.Fatal(err)
	}
	dp.shutdown()
	a.Stop()
	eventually(t, "goroutines to end", func() bool { return runtime.NumGoroutine() <= before })
}

func TestSince(t *testing.T) {
	all := []int{1, 2, 3, 2, 5}
	two := 2
	if got := since(all, &two); len(got) != 1 || got[0] != 5 {
		t.Errorf("since(2) = %v", got)
	}
	gone := 9
	if got := since(all, &gone); len(got) != 5 {
		t.Errorf("since(dropped) = %v", got)
	}
	if got := since(all, nil); len(got) != 5 {
		t.Errorf("since(nil) = %v", got)
	}
}

func TestTraceDrainedEachTick(t *testing.T) {
	var mu sync.Mutex
	var got []path.TraceRecord
	_, dp := startAgent(t, Config{
		OnTrace: func(recs []path.TraceRecord, _ uint64) {
			mu.Lock()
			got = append(got, recs...)
			mu.Unlock()
		},
	})
	dp.mu.Lock()
	dp.probeOK["A"], dp.probeOK["B"] = true, true
	dp.mu.Unlock()
	eventually(t, "probe trace records", func() bool {
		mu.Lock()
		defer mu.Unlock()
		var req, res bool
		for _, r := range got {
			if r.Kind == path.TraceProbeRequested {
				req = true
			}
			if r.Kind == path.TraceProbeResult {
				res = true
			}
		}
		return req && res
	})
}

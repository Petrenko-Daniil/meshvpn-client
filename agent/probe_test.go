package agent

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"meshvpn.local/core/path"
)

// stepClock is a manual agent clock (Unix ms).
type stepClock struct{ ms atomic.Int64 }

func (c *stepClock) Now() int64              { return c.ms.Load() }
func (c *stepClock) advance(d time.Duration) { c.ms.Add(d.Milliseconds()) }

// echoDP answers every probe later, through Result, with the spec's ID.
type echoDP struct {
	*fakeDP
	startErr error
}

func (e *echoDP) Probe(_ context.Context, _ path.PathID, spec path.ProbeSpec) (path.ProbeID, error) {
	if e.startErr != nil {
		return 0, e.startErr
	}
	return spec.ID, nil
}

func TestClassifyProbe(t *testing.T) {
	for _, tc := range []struct {
		r    path.ProbeResult
		want ProbeClass
	}{
		{path.ProbeResult{OK: true}, ProbeOK},
		{path.ProbeResult{Cause: path.CauseNoConn}, ProbeNoConn},
		{path.ProbeResult{Cause: probeStartCause + "no probe target"}, ProbeNotStarted},
		{path.ProbeResult{Cause: "dial: context deadline exceeded"}, ProbeTimeout},
		{path.ProbeResult{Cause: "i/o timeout"}, ProbeTimeout},
		{path.ProbeResult{Cause: "short body 100 < 65536"}, ProbeFailed},
		{path.ProbeResult{Cause: "connection reset by peer"}, ProbeFailed},
	} {
		if got := ClassifyProbe(tc.r); got != tc.want {
			t.Errorf("%+v: got %v, want %v", tc.r, got, tc.want)
		}
	}
	for c, s := range map[ProbeClass]string{ProbeOK: "ok", ProbeFailed: "failed", ProbeTimeout: "timeout",
		ProbeNoConn: "no_conn", ProbeNotStarted: "not_started", 99: "unknown"} {
		if c.String() != s {
			t.Errorf("%d: %q", c, c.String())
		}
	}
}

// TestOnProbeEvents drives execute and observe directly with a manual
// clock: the callback gets path, kind, class and the exact duration.
func TestOnProbeEvents(t *testing.T) {
	clk := &stepClock{}
	clk.ms.Store(1_700_000_000_000)
	var mu sync.Mutex
	var got []ProbeEvent
	a := New(Config{Clock: clk, OnProbe: func(ev ProbeEvent) {
		mu.Lock()
		got = append(got, ev)
		mu.Unlock()
	}}, cands())
	dp := &echoDP{fakeDP: newFakeDP()}
	a.dp = dp
	ctx := context.Background()

	a.execute(ctx, path.Action{Kind: path.ActProbe, Path: "A", Probe: path.ProbeSpec{ID: 41, Kind: path.ProbeDeep}})
	clk.advance(250 * time.Millisecond)
	a.observe(path.Event{ProbeResult: &path.ProbeResult{Probe: 41, Path: "A", Kind: path.ProbeDeep, OK: true, RTT: 40 * time.Millisecond, Bytes: 65536}})

	a.execute(ctx, path.Action{Kind: path.ActProbe, Path: "B", Probe: path.ProbeSpec{ID: 42, Kind: path.ProbeLight}})
	clk.advance(3 * time.Second)
	a.observe(path.Event{ProbeResult: &path.ProbeResult{Probe: 42, Path: "B", Kind: path.ProbeLight, Cause: "context deadline exceeded"}})

	// A result whose start was never seen has no duration.
	a.observe(path.Event{ProbeResult: &path.ProbeResult{Probe: 99, Path: "B", Cause: path.CauseNoConn}})

	dp.startErr = errors.New("no probe target")
	a.execute(ctx, path.Action{Kind: path.ActProbe, Path: "A", Probe: path.ProbeSpec{ID: 43, Kind: path.ProbeLight}})

	want := []ProbeEvent{
		{Path: "A", Probe: 41, Kind: path.ProbeDeep, Class: ProbeOK, Duration: 250 * time.Millisecond, RTT: 40 * time.Millisecond, Bytes: 65536},
		{Path: "B", Probe: 42, Kind: path.ProbeLight, Class: ProbeTimeout, Duration: 3 * time.Second, Cause: "context deadline exceeded"},
		{Path: "B", Probe: 99, Kind: path.ProbeLight, Class: ProbeNoConn, Cause: path.CauseNoConn},
		{Path: "A", Probe: 43, Kind: path.ProbeLight, Class: ProbeNotStarted, Cause: probeStartCause + "no probe target"},
	}
	mu.Lock()
	defer mu.Unlock()
	if len(got) != len(want) {
		t.Fatalf("got %d events: %+v", len(got), got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("event %d:\n got %+v\nwant %+v", i, got[i], want[i])
		}
	}
	if n := len(a.probeStarts); n != 0 {
		t.Errorf("%d probe starts left", n)
	}
}

// TestProbeStartsExpire: a start whose result never arrives is dropped
// after probeStartTTL; without OnProbe nothing is recorded at all.
func TestProbeStartsExpire(t *testing.T) {
	clk := &stepClock{}
	a := New(Config{Clock: clk, OnProbe: func(ProbeEvent) {}}, cands())
	a.dp = &echoDP{fakeDP: newFakeDP()}
	ctx := context.Background()
	a.execute(ctx, path.Action{Kind: path.ActProbe, Path: "A", Probe: path.ProbeSpec{ID: 1}})
	clk.advance(probeStartTTL + time.Second)
	a.execute(ctx, path.Action{Kind: path.ActProbe, Path: "A", Probe: path.ProbeSpec{ID: 2}})
	if _, ok := a.probeStarts[1]; ok || len(a.probeStarts) != 1 {
		t.Fatalf("probe starts: %v", a.probeStarts)
	}

	b := New(Config{Clock: clk}, cands())
	b.dp = &echoDP{fakeDP: newFakeDP()}
	b.execute(ctx, path.Action{Kind: path.ActProbe, Path: "A", Probe: path.ProbeSpec{ID: 1}})
	if len(b.probeStarts) != 0 {
		t.Fatal("probe start recorded without OnProbe")
	}
}

// TestOnProbeFromRunningAgent: the callback fires from the live loops.
func TestOnProbeFromRunningAgent(t *testing.T) {
	var n atomic.Int64
	_, dp := startAgent(t, Config{OnProbe: func(ev ProbeEvent) {
		if ev.Path != "" {
			n.Add(1)
		}
	}})
	dp.mu.Lock()
	dp.probeOK["A"] = true
	dp.mu.Unlock()
	eventually(t, "probe callbacks", func() bool { return n.Load() > 0 })
}

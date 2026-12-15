package agent

import (
	"context"
	"sync"
	"testing"
	"time"

	"meshvpn.local/client/telemetry"
	"meshvpn.local/core/path"
)

type fakeTelClock struct {
	mu   sync.Mutex
	wall time.Time
	mono time.Duration
}

func (c *fakeTelClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.wall
}

func (c *fakeTelClock) Mono() time.Duration {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.mono
}

// Implement path.Clock (Unix milliseconds) too.
type fakePathClock struct {
	c *fakeTelClock
}

func (p fakePathClock) Now() int64 { return p.c.Now().UnixMilli() }

func (c *fakeTelClock) advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.wall = c.wall.Add(d)
	c.mono += d
}

func (c *fakeTelClock) sleep(wallJump, monoStep time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.wall = c.wall.Add(wallJump)
	c.mono += monoStep
}

func TestAgentTelemetryTickDrainSnapshotSleepAndNet(t *testing.T) {
	dir := t.TempDir()
	clk := &fakeTelClock{wall: time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)}
	rec, err := telemetry.Open(telemetry.Config{
		Dir:       dir,
		Clock:     clk,
		ProcID:    777,
		SessionID: "10000000000000000000000000000001",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rec.Close() }()

	var netMu sync.Mutex
	curNet := telemetry.NetState{Iface: "wlan0", HasDefaultRoute: true}
	netMon := telemetry.NewNetMonitorWithFunc(func() (telemetry.NetState, error) {
		netMu.Lock()
		defer netMu.Unlock()
		return curNet, nil
	})

	// Use a 10 s real ticker so we drive tickOnce deterministically in this test
	// (3 * tick = 30 s, so a 10 m wall-vs-mono jump triggers host.sleep/resume).
	a := New(Config{
		Clock:        fakePathClock{clk},
		TickInterval: 10 * time.Second,
		Telemetry: &TelemetryConfig{
			Recorder:         rec,
			Mode:             "tun",
			SnapshotInterval: 60 * time.Second,
			NetPollInterval:  2 * time.Second,
			NetMonitor:       netMon,
		},
	}, cands())
	dp := newFakeDP()
	if err := a.Start(dp); err != nil {
		t.Fatal(err)
	}
	defer dp.shutdown()

	// Route a connection and fail path A twice to trigger transition + switch.
	d := a.Decider()
	d.Route(path.ConnMeta{Conn: 1, Network: path.NetTCP, Destination: "example.org"})
	a.observe(path.Event{DialFailed: &path.DialFailed{Conn: 1, Path: "A", Cause: "timeout"}})
	d.Route(path.ConnMeta{Conn: 2, Network: path.NetTCP, Destination: "example.org"})
	a.observe(path.Event{DialFailed: &path.DialFailed{Conn: 2, Path: "A", Cause: "timeout"}})

	clk.advance(150 * time.Millisecond)
	a.tickOnce(context.Background())

	// Lose default route after 2 s.
	netMu.Lock()
	curNet = telemetry.NetState{HasDefaultRoute: false}
	netMu.Unlock()
	clk.advance(2 * time.Second)
	a.tickOnce(context.Background())

	// Restore default route on eth0 and cross 60 s snapshot interval.
	netMu.Lock()
	curNet = telemetry.NetState{Iface: "eth0", HasDefaultRoute: true}
	netMu.Unlock()
	clk.advance(60 * time.Second)
	a.tickOnce(context.Background())

	// Simulate 10m host sleep.
	clk.sleep(10*time.Minute, 150*time.Millisecond)
	a.tickOnce(context.Background())

	clk.advance(time.Minute)
	a.StopWithReason(telemetry.DownSignal, "SIGTERM")

	recs, torn, err := telemetry.ReadDir(dir)
	if err != nil || torn != 0 {
		t.Fatalf("ReadDir: torn=%d err=%v", torn, err)
	}

	kinds := map[string]int{}
	for _, r := range recs {
		kinds[r.Kind]++
	}
	for _, need := range []string{
		telemetry.KindSessionUp,
		telemetry.KindSessionDown,
		telemetry.KindNetChange,
		telemetry.KindPathSnapshot,
		telemetry.KindPathTransition,
		telemetry.KindPathSwitch,
		telemetry.KindHostSleep,
		telemetry.KindHostResume,
	} {
		if kinds[need] == 0 {
			t.Errorf("missing expected telemetry kind %q (got counts: %v)", need, kinds)
		}
	}
	if kinds[telemetry.KindPathSnapshot] < 2 {
		t.Errorf("expected at least 2 snapshots (initial + periodic), got %d", kinds[telemetry.KindPathSnapshot])
	}

	tl := telemetry.Analyze(recs, torn, telemetry.AnalyzeOptions{})
	if len(tl.Sessions) != 1 || tl.Sessions[0].EndReason != telemetry.DownSignal {
		t.Fatalf("sessions = %+v", tl.Sessions)
	}
	hasSleep, hasOffline := false, false
	for _, g := range tl.Gaps {
		if g.Kind == telemetry.GapSleep {
			hasSleep = true
		}
		if g.Kind == telemetry.GapOffline {
			hasOffline = true
		}
	}
	if !hasSleep || !hasOffline {
		t.Fatalf("expected both sleep and offline gaps, got %+v", tl.Gaps)
	}
}

func TestAgentStartRecoversUncleanPriorSession(t *testing.T) {
	dir := t.TempDir()
	clk := &fakeTelClock{wall: time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)}

	// Simulate prior crashed session (no session.down).
	rec1, err := telemetry.Open(telemetry.Config{
		Dir:       dir,
		Clock:     clk,
		ProcID:    100,
		SessionID: "10000000000000000000000000000001",
	})
	if err != nil {
		t.Fatal(err)
	}
	_ = rec1.RecordSessionUp("tun", []string{"A", "B"})
	_ = rec1.Close()

	clk.advance(5 * time.Minute)
	rec2, err := telemetry.Open(telemetry.Config{
		Dir:       dir,
		Clock:     clk,
		ProcID:    200,
		SessionID: "10000000000000000000000000000002",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rec2.Close() }()

	a := New(Config{
		Clock:        fakePathClock{clk},
		TickInterval: time.Hour,
		Telemetry: &TelemetryConfig{
			Recorder:          rec2,
			Mode:              "tun",
			DisableNetMonitor: true,
		},
	}, cands())
	dp := newFakeDP()
	if err := a.Start(dp); err != nil {
		t.Fatal(err)
	}
	clk.advance(time.Minute)
	a.StopWithReason(telemetry.DownSignal, "SIGTERM")
	dp.shutdown()

	recs, torn, err := telemetry.ReadDir(dir)
	if err != nil || torn != 0 {
		t.Fatalf("ReadDir: torn=%d err=%v", torn, err)
	}
	tl := telemetry.Analyze(recs, torn, telemetry.AnalyzeOptions{})
	if len(tl.Gaps) != 1 || tl.Gaps[0].Kind != telemetry.GapCrash {
		t.Fatalf("gaps = %+v, want 1 crash gap", tl.Gaps)
	}
}

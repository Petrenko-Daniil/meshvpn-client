package agent

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"meshvpn.local/client/telemetry"
	"meshvpn.local/core/path"
)

// failEnsureDP is a fakeDP whose EnsurePaths always fails.
type failEnsureDP struct {
	*fakeDP
	err error
}

func (f failEnsureDP) EnsurePaths(context.Context, []path.PathSpec) error { return f.err }

func TestStartTwiceReturnsError(t *testing.T) {
	a := New(Config{TickInterval: time.Hour}, cands())
	dp := newFakeDP()
	if err := a.Start(dp); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { a.Stop(); dp.shutdown() })
	if err := a.Start(dp); err == nil || !strings.Contains(err.Error(), "already started") {
		t.Fatalf("second Start: want 'already started' error, got %v", err)
	}
	// The second call must not have disturbed the running paths.
	if d := a.Decider().Route(path.ConnMeta{Network: "tcp"}); d.Reject || d.Path == "" {
		t.Fatalf("Route after rejected second Start: %+v", d)
	}
}

func TestStopBeforeStartMakesStartNoop(t *testing.T) {
	a := New(Config{TickInterval: time.Hour}, cands())
	a.Stop()
	dp := newFakeDP()
	if err := a.Start(dp); err != nil {
		t.Fatalf("Start after Stop: want nil, got %v", err)
	}
	if len(dp.ensured) != 0 {
		t.Fatalf("Start after Stop materialised paths: %+v", dp.ensured)
	}
	if d := a.Decider().Route(path.ConnMeta{Network: "tcp"}); !d.Reject || d.Reason != path.ReasonNoPath {
		t.Fatalf("Route after Stop-then-Start: %+v", d)
	}
}

func TestEnsurePathsFailureKeepsRoutesRejected(t *testing.T) {
	wantErr := errors.New("tun not ready")
	a := New(Config{TickInterval: time.Hour}, cands())
	dp := failEnsureDP{fakeDP: newFakeDP(), err: wantErr}
	if err := a.Start(dp); !errors.Is(err, wantErr) {
		t.Fatalf("Start: want %v, got %v", wantErr, err)
	}
	d := a.Decider().Route(path.ConnMeta{Network: "tcp"})
	if !d.Reject || d.Path != "" || d.Reason != path.ReasonNoPath {
		t.Fatalf("Route after failed EnsurePaths must reject: %+v", d)
	}
	// Stop after a failed Start must not hang or panic, and is repeatable.
	a.Stop()
	a.Stop()
}

func TestStopIsIdempotentAndWritesSessionDownOnce(t *testing.T) {
	dir := t.TempDir()
	clk := &fakeTelClock{wall: time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)}
	rec, err := telemetry.Open(telemetry.Config{
		Dir:       dir,
		Clock:     clk,
		ProcID:    778,
		SessionID: "10000000000000000000000000000002",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rec.Close() }()

	a := New(Config{
		Clock:        fakePathClock{clk},
		TickInterval: time.Hour,
		Telemetry:    &TelemetryConfig{Recorder: rec, Mode: "tun", DisableNetMonitor: true},
	}, cands())
	dp := newFakeDP()
	if err := a.Start(dp); err != nil {
		t.Fatal(err)
	}
	defer dp.shutdown()

	clk.advance(time.Second)
	a.StopWithReason("sigterm", "first")
	clk.advance(time.Second)
	a.StopWithReason("other", "second")
	a.Stop()

	recs, torn, err := telemetry.ReadDir(dir)
	if err != nil || torn != 0 {
		t.Fatalf("ReadDir: torn=%d err=%v", torn, err)
	}
	downs := 0
	for _, r := range recs {
		if r.Kind == telemetry.KindSessionDown {
			downs++
		}
	}
	if downs != 1 {
		t.Fatalf("session.down records: want exactly 1, got %d", downs)
	}
	tl := telemetry.Analyze(recs, torn, telemetry.AnalyzeOptions{})
	if len(tl.Sessions) != 1 || tl.Sessions[0].EndReason != "sigterm" {
		t.Fatalf("sessions after repeated Stop: %+v", tl.Sessions)
	}
}

// Network-change recovery: a route loss and its restoration are both recorded
// once, a failing poll records nothing and does not stop the tick loop, and the
// kernel keeps routing through the candidate paths afterwards.
func TestNetworkChangeRecovery(t *testing.T) {
	dir := t.TempDir()
	clk := &fakeTelClock{wall: time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)}
	rec, err := telemetry.Open(telemetry.Config{
		Dir:       dir,
		Clock:     clk,
		ProcID:    779,
		SessionID: "10000000000000000000000000000003",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rec.Close() }()

	state := telemetry.NetState{Iface: "wlan0", HasDefaultRoute: true}
	pollErr := false
	netMon := telemetry.NewNetMonitorWithFunc(func() (telemetry.NetState, error) {
		if pollErr {
			return telemetry.NetState{}, errors.New("route table unreadable")
		}
		return state, nil
	})

	a := New(Config{
		Clock:        fakePathClock{clk},
		TickInterval: time.Hour,
		Telemetry: &TelemetryConfig{
			Recorder:         rec,
			Mode:             "tun",
			NetPollInterval:  time.Second,
			SnapshotInterval: time.Hour,
			NetMonitor:       netMon,
		},
	}, cands())
	dp := newFakeDP()
	if err := a.Start(dp); err != nil {
		t.Fatal(err)
	}
	defer dp.shutdown()
	t.Cleanup(a.Stop)

	netChanges := func() int {
		recs, torn, err := telemetry.ReadDir(dir)
		if err != nil || torn != 0 {
			t.Fatalf("ReadDir: torn=%d err=%v", torn, err)
		}
		n := 0
		for _, r := range recs {
			if r.Kind == telemetry.KindNetChange {
				n++
			}
		}
		return n
	}
	if got := netChanges(); got != 1 {
		t.Fatalf("net.change after Start: want 1 (initial state), got %d", got)
	}

	ctx := context.Background()
	step := func(d time.Duration) {
		clk.advance(d)
		a.tickOnce(ctx)
	}

	// Default route lost: recorded as a change.
	state = telemetry.NetState{HasDefaultRoute: false}
	step(2 * time.Second)
	if got := netChanges(); got != 2 {
		t.Fatalf("after route loss: want 2 net.change, got %d", got)
	}

	// Poll fails while offline: nothing recorded, agent still ticks and routes.
	pollErr = true
	step(2 * time.Second)
	if got := netChanges(); got != 2 {
		t.Fatalf("after failing poll: want still 2 net.change, got %d", got)
	}
	if d := a.Decider().Route(path.ConnMeta{Conn: 9, Network: path.NetTCP, Destination: "example.org"}); d.Reject {
		t.Fatalf("Route while network poll fails must still use candidates: %+v", d)
	}

	// Route restored on a new interface: recorded, and the tick loop keeps working.
	pollErr = false
	state = telemetry.NetState{Iface: "eth0", HasDefaultRoute: true}
	step(2 * time.Second)
	if got := netChanges(); got != 3 {
		t.Fatalf("after route restore: want 3 net.change, got %d", got)
	}
	if d := a.Decider().Route(path.ConnMeta{Conn: 10, Network: path.NetTCP, Destination: "example.org"}); d.Reject || d.Path == "" {
		t.Fatalf("Route after network recovery: %+v", d)
	}
}

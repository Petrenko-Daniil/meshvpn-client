package agent

import (
	"context"
	"runtime"
	"testing"
	"time"

	"meshvpn.local/core/path"
)

type blockingEnsureDP struct {
	*fakeDP
	entered chan struct{}
	release chan struct{}
}

func (b *blockingEnsureDP) EnsurePaths(ctx context.Context, specs []path.PathSpec) error {
	close(b.entered)
	<-b.release
	return b.fakeDP.EnsurePaths(ctx, specs)
}

// TestStartStopConcurrentNoRaceOrLeak reproduces the race on a.cancel between
// Start and Stop and the leaked eventLoop/tickLoop goroutines when Stop is
// called while Start is blocked in EnsurePaths.
func TestStartStopConcurrentNoRaceOrLeak(t *testing.T) {
	before := runtime.NumGoroutine()
	a := New(Config{TickInterval: 5 * time.Millisecond}, cands())
	dp := &blockingEnsureDP{
		fakeDP:  newFakeDP(),
		entered: make(chan struct{}),
		release: make(chan struct{}),
	}
	defer dp.shutdown()

	startDone := make(chan error, 1)
	go func() {
		startDone <- a.Start(dp)
	}()
	select {
	case <-dp.entered:
	case <-time.After(2 * time.Second):
		t.Fatal("EnsurePaths was not entered")
	}

	a.Stop()
	close(dp.release)
	if err := <-startDone; err != nil {
		t.Fatalf("Start: %v", err)
	}
	time.Sleep(30 * time.Millisecond)
	if got := runtime.NumGoroutine(); got > before {
		t.Fatalf("goroutines leaked after Stop during Start: before=%d after=%d", before, got)
	}
}

// TestProbeStartsExpireAfterBackwardClockJump reproduces stale probeStarts
// entries surviving indefinitely after a backward wall-clock jump larger than
// probeStartTTL.
func TestProbeStartsExpireAfterBackwardClockJump(t *testing.T) {
	clk := &stepClock{}
	clk.ms.Store(1_700_000_000_000)
	a := New(Config{Clock: clk, OnProbe: func(ProbeEvent) {}}, cands())
	a.dp = &echoDP{fakeDP: newFakeDP()}
	ctx := context.Background()

	a.execute(ctx, path.Action{Kind: path.ActProbe, Path: "A", Probe: path.ProbeSpec{ID: 1}})
	// Wall clock jumps backward past probeStartTTL.
	clk.advance(-(probeStartTTL + time.Second))
	a.execute(ctx, path.Action{Kind: path.ActProbe, Path: "A", Probe: path.ProbeSpec{ID: 2}})
	if _, ok := a.probeStarts[1]; ok || len(a.probeStarts) != 1 {
		t.Fatalf("stale probe start survived backward clock jump: %v", a.probeStarts)
	}
}

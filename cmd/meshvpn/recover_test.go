package main

import (
	"context"
	"errors"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"meshvpn.local/client/platform"
	"meshvpn.local/client/telemetry"
)

type fakeRecoverClock struct {
	mu   sync.Mutex
	wall time.Time
	mono time.Duration
}

func newFakeRecoverClock() *fakeRecoverClock {
	return &fakeRecoverClock{wall: time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)}
}

func (c *fakeRecoverClock) Now() time.Time      { c.mu.Lock(); defer c.mu.Unlock(); return c.wall }
func (c *fakeRecoverClock) Mono() time.Duration { c.mu.Lock(); defer c.mu.Unlock(); return c.mono }
func (c *fakeRecoverClock) advance(wall, mono time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.wall = c.wall.Add(wall)
	c.mono += mono
}

func gwA() platform.Gateway {
	return platform.Gateway{IfIndex: 7, Iface: "wlan0", NextHop: netip.MustParseAddr("192.168.1.1"), Metric: 100, Present: true}
}

func gwB() platform.Gateway {
	return platform.Gateway{IfIndex: 12, Iface: "wlan1", NextHop: netip.MustParseAddr("10.0.0.1"), Metric: 50, Present: true}
}

func TestNetRecovererGatewayChangesAndSleep(t *testing.T) {
	clk := newFakeRecoverClock()
	cur := gwA()
	var pollErr error
	var recoverErr error
	var recovers int
	var reasons []string

	r := &netRecoverer{
		poll: func() (platform.Gateway, error) {
			return cur, pollErr
		},
		recover: func(context.Context) error {
			recovers++
			return recoverErr
		},
		clock:       clk,
		sleep:       telemetry.NewSleepDetector(2 * time.Second),
		log:         quietLog(),
		timeout:     5 * time.Second,
		onRecovered: func(reason string) { reasons = append(reasons, reason) },
	}

	ctx := context.Background()
	// First step records baseline only.
	r.step(ctx)
	if recovers != 0 {
		t.Fatalf("baseline step triggered %d recoveries", recovers)
	}

	// Same gateway: no recovery.
	clk.advance(2*time.Second, 2*time.Second)
	r.step(ctx)
	if recovers != 0 {
		t.Fatalf("unchanged gateway triggered %d recoveries", recovers)
	}

	// Poll error: does not trigger recovery.
	pollErr = errors.New("transient")
	clk.advance(2*time.Second, 2*time.Second)
	r.step(ctx)
	if recovers != 0 {
		t.Fatalf("poll error triggered %d recoveries", recovers)
	}
	pollErr = nil

	// Gateway switch (different iface and nexthop): recovers immediately.
	cur = gwB()
	clk.advance(2*time.Second, 2*time.Second)
	r.step(ctx)
	if recovers != 1 || reasons[len(reasons)-1] != "gateway_changed" {
		t.Fatalf("gateway switch: recovers=%d reasons=%v", recovers, reasons)
	}

	// Same interface, different gateway IP (DHCP renewal): recovers immediately.
	cur.NextHop = netip.MustParseAddr("10.0.1.1")
	clk.advance(2*time.Second, 2*time.Second)
	r.step(ctx)
	if recovers != 2 || reasons[len(reasons)-1] != "gateway_changed" {
		t.Fatalf("gateway IP change: recovers=%d reasons=%v", recovers, reasons)
	}

	// Same gateway, sleep/resume jump (wall +60s, mono +2s): recovers immediately.
	clk.advance(60*time.Second, 2*time.Second)
	r.step(ctx)
	if recovers != 3 || reasons[len(reasons)-1] != "sleep_resume" {
		t.Fatalf("sleep/resume: recovers=%d reasons=%v", recovers, reasons)
	}

	// Gateway disappears: does NOT call recover yet.
	cur = platform.Gateway{}
	clk.advance(2*time.Second, 2*time.Second)
	r.step(ctx)
	if recovers != 3 {
		t.Fatalf("gateway loss triggered recover while offline: recovers=%d", recovers)
	}

	// Same gateway returns after disconnect: MUST recover.
	cur = gwB()
	cur.NextHop = netip.MustParseAddr("10.0.1.1")
	clk.advance(2*time.Second, 2*time.Second)
	r.step(ctx)
	if recovers != 4 {
		t.Fatalf("gateway restored did not trigger recover: recovers=%d reasons=%v", recovers, reasons)
	}
}

func TestNetRecovererSleepWhileOfflineDefersUntilGateway(t *testing.T) {
	clk := newFakeRecoverClock()
	cur := gwA()
	var recovers int
	var lastReason string

	r := &netRecoverer{
		poll:        func() (platform.Gateway, error) { return cur, nil },
		recover:     func(context.Context) error { recovers++; return nil },
		clock:       clk,
		sleep:       telemetry.NewSleepDetector(2 * time.Second),
		log:         quietLog(),
		timeout:     5 * time.Second,
		onRecovered: func(reason string) { lastReason = reason },
	}
	ctx := context.Background()
	r.step(ctx)

	// Wake from sleep before DHCP has assigned a gateway.
	cur = platform.Gateway{}
	clk.advance(30*time.Second, 2*time.Second)
	r.step(ctx)
	if recovers != 0 {
		t.Fatalf("recovered while gateway absent: %d", recovers)
	}

	// Gateway arrives next tick: deferred sleep recovery runs immediately.
	cur = gwA()
	clk.advance(2*time.Second, 2*time.Second)
	r.step(ctx)
	if recovers != 1 || lastReason != "sleep_resume" {
		t.Fatalf("expected deferred sleep_resume recovery, got recovers=%d reason=%q", recovers, lastReason)
	}
}

func TestNetRecovererBackoffAndStatusClear(t *testing.T) {
	clk := newFakeRecoverClock()
	cur := gwA()
	fail := true
	var recovers int
	sw := newStatusWriter(t.TempDir(), "tun", nil, 0, quietLog())

	r := &netRecoverer{
		poll: func() (platform.Gateway, error) { return cur, nil },
		recover: func(context.Context) error {
			recovers++
			if fail {
				return errors.New("temp failure")
			}
			return nil
		},
		clock:   clk,
		sleep:   telemetry.NewSleepDetector(2 * time.Second),
		log:     quietLog(),
		status:  sw,
		timeout: 5 * time.Second,
	}
	ctx := context.Background()
	r.step(ctx)

	cur = gwB()
	clk.advance(2*time.Second, 2*time.Second)
	r.step(ctx)
	if recovers != 1 {
		t.Fatalf("expected 1st attempt, got %d", recovers)
	}
	if sw.rep.LastError != "network recovery: temp failure" {
		t.Fatalf("unexpected status error: %q", sw.rep.LastError)
	}

	// Within 1s backoff: must not retry.
	clk.advance(500*time.Millisecond, 500*time.Millisecond)
	r.step(ctx)
	if recovers != 1 {
		t.Fatalf("retried during backoff: %d", recovers)
	}

	// After backoff elapses and failure clears: retries and clears status error.
	fail = false
	clk.advance(1*time.Second, 1*time.Second)
	r.step(ctx)
	if recovers != 2 {
		t.Fatalf("did not retry after backoff: %d", recovers)
	}
	if sw.rep.LastError != "" {
		t.Fatalf("status error not cleared after recovery: %q", sw.rep.LastError)
	}
}

func TestStartNetRecovererWaitsForInFlightOnStop(t *testing.T) {
	entered := make(chan struct{})
	release := make(chan struct{})
	var finished atomic.Bool
	var polls atomic.Int32

	stop := startNetRecoverer(netRecovererSetup{
		poll: func() (platform.Gateway, error) {
			if polls.Add(1) == 1 {
				return gwA(), nil
			}
			return gwB(), nil
		},
		recover: func(ctx context.Context) error {
			close(entered)
			select {
			case <-release:
			case <-ctx.Done():
			}
			time.Sleep(20 * time.Millisecond)
			finished.Store(true)
			return ctx.Err()
		},
		interval: 15 * time.Millisecond,
		timeout:  2 * time.Second,
		log:      quietLog(),
	})

	select {
	case <-entered:
	case <-time.After(3 * time.Second):
		t.Fatal("recoverer never invoked recover")
	}

	stopped := make(chan struct{})
	go func() {
		stop()
		close(stopped)
	}()
	close(release)
	select {
	case <-stopped:
	case <-time.After(3 * time.Second):
		t.Fatal("stop did not return")
	}
	if !finished.Load() {
		t.Fatal("stop returned before in-flight recover finished")
	}
}

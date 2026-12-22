package main

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"sync/atomic"
	"testing"
	"time"
)

func TestLANWatcherPollsUntilStopped(t *testing.T) {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	var calls atomic.Int32
	stop := startLANWatcher(func(ctx context.Context) error {
		if _, ok := ctx.Deadline(); !ok {
			t.Error("refresh without a deadline")
		}
		// A failure must not end the watcher: the next tick retries.
		if calls.Add(1) == 1 {
			return errors.New("transient")
		}
		return nil
	}, time.Millisecond, time.Second, log)
	deadline := time.Now().Add(5 * time.Second)
	for calls.Load() < 3 {
		if time.Now().After(deadline) {
			t.Fatalf("watcher polled %d times", calls.Load())
		}
		time.Sleep(time.Millisecond)
	}
	stop()
	n := calls.Load()
	time.Sleep(20 * time.Millisecond)
	if calls.Load() != n {
		t.Fatal("refresh after stop")
	}
	stop() // idempotent

	startLANWatcher(nil, time.Millisecond, time.Second, log)()
}

//go:build !windows

package main

import (
	"syscall"
	"testing"
	"time"
)

func TestWatchSignalsCatchesSIGHUPBeforeWait(t *testing.T) {
	sigs := watchSignals()
	defer sigs.stop()

	// Send SIGHUP before waitForSignalSet starts, mirroring a reload sent
	// immediately after systemd receives READY=1.
	if err := syscall.Kill(syscall.Getpid(), syscall.SIGHUP); err != nil {
		t.Fatalf("kill SIGHUP: %v", err)
	}

	reloaded := make(chan struct{}, 1)
	done := make(chan syscall.Signal, 1)
	go func() {
		sig := waitForSignalSet(sigs, quietLog(), nil, "", nil, func() {
			reloaded <- struct{}{}
		})
		done <- sig.(syscall.Signal)
	}()

	select {
	case <-reloaded:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for SIGHUP reload callback")
	}

	if err := syscall.Kill(syscall.Getpid(), syscall.SIGTERM); err != nil {
		t.Fatalf("kill SIGTERM: %v", err)
	}
	select {
	case got := <-done:
		if got != syscall.SIGTERM {
			t.Fatalf("got signal %v, want SIGTERM", got)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for SIGTERM")
	}
}

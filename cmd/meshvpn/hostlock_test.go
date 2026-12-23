package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// No test may touch the host's lock.
func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "meshvpn-hostlock-*")
	if err != nil {
		panic(err)
	}
	path := os.Getenv("MESHVPN_TEST_HOSTLOCK") // set for helper processes
	if path == "" {
		path = filepath.Join(dir, "killswitch.lock")
	}
	hostLockPath = func() (string, error) { return path, nil }
	code := m.Run()
	_ = os.RemoveAll(dir)
	os.Exit(code)
}

// fakeUp holds the host lock as a running `up` would.
func fakeUp(t *testing.T) *upLock {
	t.Helper()
	lk, err := takeHostLock(hostRoleUp, nil, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(lk.release)
	return lk
}

func fakeStopUp(t *testing.T, f func(path string, pid int) error) {
	t.Helper()
	old := stopUp
	stopUp = f
	t.Cleanup(func() { stopUp = old })
}

func noTeardown(t *testing.T) func(context.Context, *sysFlags) error {
	return func(context.Context, *sysFlags) error {
		t.Error("downFn must not run while an up is live")
		return nil
	}
}

// An `up` with another --state-dir owns the same kill switch.
func TestDownSeesUpWithOtherStateDir(t *testing.T) {
	up := fakeUp(t)
	var stderr bytes.Buffer
	err := runDown([]string{"--state-dir", t.TempDir()}, &stderr, noTeardown(t))
	if err == nil || !strings.Contains(err.Error(), "still running") || !strings.Contains(err.Error(), "--force") {
		t.Fatalf("err = %v, want a refusal naming --force", err)
	}

	// --force stops it and tears down only after it has let go.
	released := false
	fakeStopUp(t, func(_ string, pid int) error {
		if pid != os.Getpid() {
			t.Errorf("stop pid %d", pid)
		}
		released = true
		up.release()
		return nil
	})
	called := false
	err = runDown([]string{"--state-dir", t.TempDir(), "--force"}, &stderr, func(context.Context, *sysFlags) error {
		called = true
		if _, lerr := takeHostLock(hostRoleUp, nil, 0); lerr == nil {
			return errors.New("an up could start during down")
		}
		return nil
	})
	if err != nil || !called || !released {
		t.Fatalf("err=%v called=%v released=%v", err, called, released)
	}
	if !strings.Contains(stderr.String(), "forcing teardown") {
		t.Fatalf("stderr: %q", stderr.String())
	}
}

func TestDownForceFailsClosed(t *testing.T) {
	t.Run("holder cannot be stopped", func(t *testing.T) {
		fakeUp(t)
		fakeStopUp(t, func(string, int) error { return errors.New("no permission") })
		var stderr bytes.Buffer
		if err := runDown([]string{"--state-dir", t.TempDir(), "--force"}, &stderr, noTeardown(t)); err == nil {
			t.Fatal("expected a refusal")
		}
	})
	t.Run("holder does not exit", func(t *testing.T) {
		fakeUp(t)
		stops := 0
		_, err := takeHostLock(hostRoleDown, func(string, int) error { stops++; return nil }, 200*time.Millisecond)
		if err == nil || !strings.Contains(err.Error(), "did not release") || stops != 1 {
			t.Fatalf("err=%v stops=%d", err, stops)
		}
	})
	t.Run("host lock unusable", func(t *testing.T) {
		old := hostLockPath
		hostLockPath = func() (string, error) { return t.TempDir(), nil } // a directory
		defer func() { hostLockPath = old }()
		var stderr bytes.Buffer
		if err := runDown([]string{"--state-dir", t.TempDir(), "--force"}, &stderr, noTeardown(t)); err == nil {
			t.Fatal("expected a refusal")
		}
	})
}

// A second down (ExecStopPost after --force stopped the service) waits.
func TestHostLockWaitsForDown(t *testing.T) {
	first, err := takeHostLock(hostRoleDown, nil, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	time.AfterFunc(200*time.Millisecond, first.release)
	second, err := takeHostLock(hostRoleDown, nil, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	second.release()
}

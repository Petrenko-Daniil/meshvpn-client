//go:build linux && !android

package main

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"os/signal"
	"syscall"
	"testing"
	"time"
)

// TestHostLockHelperUp is not a test: it is the `up` of the test below.
func TestHostLockHelperUp(t *testing.T) {
	if os.Getenv("MESHVPN_TEST_HOSTLOCK") == "" {
		t.Skip("helper process")
	}
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGTERM)
	lk, err := takeHostLock(hostRoleUp, nil, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer lk.release()
	_, _ = os.Stdout.WriteString("locked\n")
	select {
	case <-sig:
	case <-time.After(time.Minute):
		t.Fatal("no SIGTERM")
	}
}

func TestDownForceStopsUpProcess(t *testing.T) {
	path, err := hostLockPath()
	if err != nil {
		t.Fatal(err)
	}
	// A stale record naming a process without the file open is not signalled.
	if err := stopUpProcess(path, os.Getppid()); !errors.Is(err, errStaleHolder) {
		t.Fatalf("stale holder: %v", err)
	}

	cmd := exec.Command(os.Args[0], "-test.run=^TestHostLockHelperUp$") //nolint:gosec // the test binary
	cmd.Env = append(os.Environ(), "MESHVPN_TEST_HOSTLOCK="+path)
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cmd.Process.Kill() }()
	if line, err := bufio.NewReader(out).ReadString('\n'); err != nil || line != "locked\n" {
		t.Fatalf("helper: %q %v", line, err)
	}
	exited := make(chan error, 1)
	go func() { exited <- cmd.Wait() }()

	called := false
	var stderr bytes.Buffer
	err = runDown([]string{"--state-dir", t.TempDir(), "--force"}, &stderr, func(context.Context, *sysFlags) error {
		called = true
		return nil
	})
	if err != nil || !called {
		t.Fatalf("called=%v err=%v stderr=%s", called, err, stderr.String())
	}
	select {
	case err := <-exited:
		if err != nil {
			t.Fatalf("helper did not stop cleanly: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("helper still running")
	}
}

package main

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"meshvpn.local/client/engine"
	"meshvpn.local/client/localapi"
	"meshvpn.local/client/pathconf"
	"meshvpn.local/core/path"
	spec "meshvpn.local/spec/localapi"
)

// fakeHost is the host `up` acts on: it records what each session did.
type fakeHost struct {
	mu        sync.Mutex
	calls     []string
	locked    bool
	bootFile  bool
	lockErr   error
	engineErr error
	detachErr error
}

func (h *fakeHost) record(call string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.calls = append(h.calls, call)
}

func (h *fakeHost) set(f func()) {
	h.mu.Lock()
	defer h.mu.Unlock()
	f()
}

func (h *fakeHost) state() (calls []string, locked, bootFile bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	calls, h.calls = h.calls, nil
	return calls, h.locked, h.bootFile
}

func (h *fakeHost) Lock(context.Context) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.calls = append(h.calls, "lock")
	if h.lockErr != nil {
		return h.lockErr
	}
	h.locked = true
	return nil
}

func (h *fakeHost) Attach(context.Context) error { h.record("attach"); return nil }

func (h *fakeHost) Detach(context.Context) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.calls = append(h.calls, "detach")
	return h.detachErr
}

func (h *fakeHost) Unlock(context.Context) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.calls = append(h.calls, "unlock")
	h.locked = false
	return nil
}

type fakeEngine struct {
	host   *fakeHost
	events chan path.Event
}

func (e *fakeEngine) Start() error                                       { e.host.record("engine-start"); return nil }
func (e *fakeEngine) Shutdown() error                                    { e.host.record("engine-stop"); return nil }
func (e *fakeEngine) ControlAddr() string                                { return "" }
func (e *fakeEngine) Dropped() uint64                                    { return 0 }
func (e *fakeEngine) EnsurePaths(context.Context, []path.PathSpec) error { return nil }
func (e *fakeEngine) CloseConn(path.ConnID, path.ReasonCode) error       { return nil }
func (e *fakeEngine) ClosePath(path.PathID, path.ReasonCode) error       { return nil }
func (e *fakeEngine) Migrate(path.ConnID, path.PathID) error             { return errors.New("unsupported") }
func (e *fakeEngine) Events() <-chan path.Event                          { return e.events }
func (e *fakeEngine) Probe(context.Context, path.PathID, path.ProbeSpec) (path.ProbeID, error) {
	return 0, errors.New("no probes in this test")
}

type upHarness struct {
	t    *testing.T
	host *fakeHost
	ctl  chan localapi.Controller
	done chan error
	// stderr is read only after done.
	stderr    bytes.Buffer
	pathsFile string
	stateDir  string
}

// startUp runs `meshvpn up` in this process against a fake host: no system
// command, socket or TUN is touched.
func startUp(t *testing.T) *upHarness {
	t.Helper()
	dir := t.TempDir()
	h := &upHarness{
		t: t, host: &fakeHost{}, ctl: make(chan localapi.Controller, 4), done: make(chan error, 1),
		pathsFile: filepath.Join(dir, "paths.json"), stateDir: filepath.Join(dir, "state"),
	}
	h.writePaths()
	t.Setenv("NOTIFY_SOCKET", "")

	oldSys, oldEng, oldAPI, oldStopping, oldStop := newUpSystem, newUpEngine, upLocalAPI, systemStoppingCheck, serviceStop
	t.Cleanup(func() {
		newUpSystem, newUpEngine, upLocalAPI, systemStoppingCheck, serviceStop = oldSys, oldEng, oldAPI, oldStopping, oldStop
	})
	serviceStop = make(chan os.Signal, 1)
	systemStoppingCheck = func(context.Context) bool { return false }
	newUpSystem = func(*sysFlags, []pathconf.Endpoint, lanSpec, bool, *slog.Logger) (*upSystem, error) {
		return &upSystem{
			Session: h.host,
			tun:     "test0",
			tunAddr: netip.MustParsePrefix("198.18.0.1/29"),
			dnsMode: func() string { return "fake" },
			saveBootKillSwitch: func(string) error {
				h.host.set(func() { h.host.bootFile = true })
				return nil
			},
			removeBootKillSwitch: func(string) error {
				h.host.set(func() { h.host.bootFile = false })
				return nil
			},
		}, nil
	}
	newUpEngine = func(engine.Config) (upEngine, error) {
		h.host.mu.Lock()
		defer h.host.mu.Unlock()
		if h.host.engineErr != nil {
			return nil, h.host.engineErr
		}
		return &fakeEngine{host: h.host, events: make(chan path.Event)}, nil
	}
	upLocalAPI = func(_ *statusWriter, ctl localapi.Controller, _ *slog.Logger) func() {
		h.ctl <- ctl
		return func() { h.host.record("api-stop") }
	}
	go func() {
		h.done <- cmdUp([]string{
			"--paths", h.pathsFile, "--state-dir", h.stateDir,
			"--telemetry-dir", filepath.Join(dir, "telemetry"),
		}, &h.stderr)
	}()
	return h
}

func (h *upHarness) writePaths() {
	h.t.Helper()
	const cfg = `{"version":0,"paths":[{"id":"e1","entry":"e1","transport":"reality-vision",` +
		`"outbound":{"type":"vless","server":"192.0.2.1","server_port":443,"uuid":"00000000-0000-0000-0000-000000000000","flow":"xtls-rprx-vision"}}]}`
	if err := os.WriteFile(h.pathsFile, []byte(cfg), 0o600); err != nil {
		h.t.Fatal(err)
	}
}

func (h *upHarness) controller() localapi.Controller {
	h.t.Helper()
	select {
	case c := <-h.ctl:
		return c
	case err := <-h.done:
		h.t.Fatalf("up ended: %v\n%s", err, h.stderr.String())
	case <-time.After(10 * time.Second):
		h.t.Fatal("no local API")
	}
	return nil
}

func (h *upHarness) status() statusReport {
	h.t.Helper()
	rep, err := readStatus(h.stateDir, time.Now().UTC(), func(int) bool { return true })
	if err != nil {
		h.t.Fatal(err)
	}
	return rep
}

func (h *upHarness) waitFor(what string, ok func(statusReport) bool) statusReport {
	h.t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		if rep := h.status(); ok(rep) {
			return rep
		}
		if time.Now().After(deadline) {
			h.t.Fatalf("timed out waiting for %s: %+v", what, h.status())
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// disconnect retries while the session is still coming up (busy).
func (h *upHarness) disconnect(c localapi.Controller) {
	h.t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		_, commit, err := c.Disconnect()
		if err == nil && commit != nil {
			commit()
			return
		}
		if time.Now().After(deadline) || (err != nil && !errors.Is(err, localapi.ErrBusy)) {
			h.t.Fatalf("disconnect: commit %v, err %v", commit != nil, err)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func (h *upHarness) waitDisconnected() statusReport {
	h.t.Helper()
	return h.waitFor("disconnected", func(r statusReport) bool { return !r.Running })
}

func (h *upHarness) connect(c localapi.Controller) {
	h.t.Helper()
	// The status turns disconnected a moment before `connect` is accepted as
	// a new session; until then it answers for the old one.
	deadline := time.Now().Add(10 * time.Second)
	for {
		st, err := c.Connect()
		if err == nil && st.State == spec.StateStarting {
			return
		}
		if time.Now().After(deadline) {
			h.t.Fatalf("connect: %q %v", st.State, err)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func (h *upHarness) stop(sig os.Signal) error {
	h.t.Helper()
	serviceStop <- sig
	return h.wait()
}

func (h *upHarness) wait() error {
	h.t.Helper()
	select {
	case err := <-h.done:
		return err
	case <-time.After(10 * time.Second):
		h.t.Fatal("up did not end")
		return nil
	}
}

var (
	upCalls   = []string{"lock", "engine-start", "attach"}
	downCalls = []string{"detach", "engine-stop", "unlock"}
)

func TestUpDisconnectConnect(t *testing.T) {
	h := startUp(t)
	c := h.controller()
	for round := range 2 {
		h.disconnect(c)
		rep := h.waitDisconnected()
		if rep.State != statusStopped || rep.Server != "" || !rep.StartedAt.IsZero() || rep.LastError != "" {
			t.Fatalf("round %d: status %+v", round, rep)
		}
		calls, locked, boot := h.host.state()
		if want := slices.Concat(upCalls, downCalls); !slices.Equal(calls, want) || locked || boot {
			t.Fatalf("round %d: calls %v, locked %v, boot file %v", round, calls, locked, boot)
		}
		// The process and its locks stay.
		if _, err := acquireUpLock(h.stateDir); !errors.Is(err, errUpRunning) {
			t.Fatalf("up lock while disconnected: %v", err)
		}
		if _, commit, err := c.Disconnect(); err != nil || commit != nil {
			t.Fatalf("repeated disconnect: commit %v, err %v", commit != nil, err)
		}
		h.connect(c)
		h.waitFor("running", func(r statusReport) bool { return r.Running })
	}
	h.disconnect(c)
	h.waitDisconnected()
	calls, _, _ := h.host.state()
	if want := slices.Concat(upCalls, downCalls); !slices.Equal(calls, want) {
		t.Fatalf("calls %v", calls)
	}
	if err := h.stop(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	calls, locked, boot := h.host.state()
	if !slices.Equal(calls, []string{"api-stop"}) || locked || boot {
		t.Fatalf("stop while disconnected: calls %v, locked %v, boot file %v", calls, locked, boot)
	}
	lk, err := acquireUpLock(h.stateDir)
	if err != nil {
		t.Fatalf("up lock after exit: %v", err)
	}
	lk.release()
}

func TestUpShutdownWhileDisconnectedArmsNextBoot(t *testing.T) {
	h := startUp(t)
	h.disconnect(h.controller())
	h.waitDisconnected()
	h.host.state()
	if err := h.stop(sigShutdown); err != nil {
		t.Fatal(err)
	}
	calls, locked, boot := h.host.state()
	if !slices.Equal(calls, []string{"api-stop"}) || locked || !boot {
		t.Fatalf("calls %v, locked %v, boot file %v", calls, locked, boot)
	}
}

func TestUpConnectFailsBeforeLock(t *testing.T) {
	h := startUp(t)
	c := h.controller()
	h.disconnect(c)
	h.waitDisconnected()
	h.host.state()

	for _, tc := range []struct {
		name  string
		calls []string
		brk   func()
		fix   func()
	}{
		{
			"config", nil,
			func() {
				if err := os.Remove(h.pathsFile); err != nil {
					t.Fatal(err)
				}
			},
			h.writePaths,
		},
		{
			"lock", []string{"lock"},
			func() { h.host.set(func() { h.host.lockErr = errors.New("boom") }) },
			func() { h.host.set(func() { h.host.lockErr = nil }) },
		},
	} {
		tc.brk()
		before := h.status().UpdatedAt
		h.connect(c)
		rep := h.waitFor(tc.name+" failure", func(r statusReport) bool {
			return r.State == statusError && !r.UpdatedAt.Equal(before)
		})
		if rep.Running || !strings.HasPrefix(rep.LastError, connectErrorPrefix) {
			t.Fatalf("%s: status %+v", tc.name, rep)
		}
		if got := rep.toLocalAPI().LastError; got != "connect failed; see the agent log" {
			t.Fatalf("%s: wire error %q", tc.name, got)
		}
		calls, locked, boot := h.host.state()
		if !slices.Equal(calls, tc.calls) || locked || boot {
			t.Fatalf("%s: calls %v, locked %v, boot file %v", tc.name, calls, locked, boot)
		}
		tc.fix()
	}

	h.connect(c)
	h.waitFor("running", func(r statusReport) bool { return r.Running && r.LastError == "" })
	// A connected `up` stops as before.
	if err := h.stop(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	calls, locked, boot := h.host.state()
	if want := slices.Concat(upCalls, []string{"api-stop"}, downCalls); !slices.Equal(calls, want) || locked || boot {
		t.Fatalf("calls %v, locked %v, boot file %v", calls, locked, boot)
	}
}

// A failure behind the kill switch ends the process with it in place, as a
// failed start does.
func TestUpConnectFailsClosedAfterLock(t *testing.T) {
	h := startUp(t)
	c := h.controller()
	h.disconnect(c)
	h.waitDisconnected()
	h.host.state()
	h.host.set(func() { h.host.engineErr = errors.New("boom") })
	h.connect(c)
	if err := h.wait(); err == nil || !strings.Contains(err.Error(), "kill switch stays") {
		t.Fatalf("err = %v", err)
	}
	calls, locked, boot := h.host.state()
	if !slices.Equal(calls, []string{"lock", "api-stop"}) || !locked || !boot {
		t.Fatalf("calls %v, locked %v, boot file %v", calls, locked, boot)
	}
}

// A disconnect that cannot clean up ends the process with the kill switch in
// place (ADR-0039 §7.4) instead of going idle.
func TestUpDisconnectCleanupErrorStaysClosed(t *testing.T) {
	h := startUp(t)
	c := h.controller()
	h.host.set(func() { h.host.detachErr = errors.New("boom") })
	h.disconnect(c)
	if err := h.wait(); err == nil || !strings.Contains(err.Error(), "kill switch stays") {
		t.Fatalf("err = %v", err)
	}
	if _, locked, boot := h.host.state(); !locked || !boot {
		t.Fatalf("locked %v, boot file %v", locked, boot)
	}
}

// A disconnect during a system shutdown keeps the kill switch and ends the
// process like the stop about to follow.
func TestUpDisconnectWhileSystemStopping(t *testing.T) {
	h := startUp(t)
	c := h.controller()
	systemStoppingCheck = func(context.Context) bool { return true }
	h.disconnect(c)
	if err := h.wait(); err != nil {
		t.Fatal(err)
	}
	if _, locked, boot := h.host.state(); !locked || !boot {
		t.Fatalf("locked %v, boot file %v", locked, boot)
	}
}

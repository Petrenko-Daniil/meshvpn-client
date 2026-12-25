package androidvpn

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"meshvpn.local/client/agent"
	"meshvpn.local/client/engine"
	"meshvpn.local/client/enroll"
	"meshvpn.local/client/pathconf"
	"meshvpn.local/client/telemetry"
	"meshvpn.local/core/path"
)

type fakeProtector struct {
	fds []int32
	err error
}

func (p *fakeProtector) Protect(fd int32) error {
	p.fds = append(p.fds, fd)
	return p.err
}

type fakeRuntime struct {
	started     bool
	stopped     bool
	startErr    error
	stopErr     error
	dropped     uint64
	controlAddr string
	setPathsErr error
}

func (f *fakeRuntime) Start() error {
	if f.startErr != nil {
		return f.startErr
	}
	f.started = true
	return nil
}

func (f *fakeRuntime) Shutdown() error {
	f.stopped = true
	return f.stopErr
}

func (f *fakeRuntime) Dropped() uint64 { return f.dropped }

func (f *fakeRuntime) SetPaths(context.Context, []path.Candidate, []path.PathID) error {
	return f.setPathsErr
}

func (f *fakeRuntime) ControlAddr() string { return f.controlAddr }

type fakeStatus struct {
	snap    agent.Snapshot
	primary path.PathID
}

func (f *fakeStatus) Snapshot() agent.Snapshot   { return f.snap }
func (f *fakeStatus) Primary(string) path.PathID { return f.primary }

func testPathFile() *pathconf.File {
	return &pathconf.File{
		Version: pathconf.Version,
		Probe:   pathconf.Probe{Target: "192.0.2.1:80"},
		Paths: []pathconf.Entry{
			{
				ID:        "p1",
				Entry:     "entry-1",
				Exit:      "exit-1",
				Transport: "socks",
				Outbound:  json.RawMessage(`{"type":"socks","tag":"x","server":"192.0.2.1","server_port":1080,"version":"5"}`),
			},
		},
	}
}

func TestRunnerValidation(t *testing.T) {
	r := NewRunner()
	p := &fakeProtector{}
	stateDir := t.TempDir()

	if err := r.Start(nil, p); err == nil {
		t.Fatal("expected error for nil config")
	}
	if err := r.Start(&Config{TunFD: 10, StateDir: stateDir}, nil); err == nil {
		t.Fatal("expected error for nil protector")
	}
	for i, bad := range []Config{
		{TunFD: 0, StateDir: stateDir},
		{TunFD: -3, StateDir: stateDir},
		{TunFD: 10, StateDir: ""},
		{TunFD: 10, StateDir: stateDir, TunName: "this-name-is-too-long"},
		{TunFD: 10, StateDir: stateDir, MTU: -1},
		{TunFD: 10, StateDir: stateDir, TunAddress: "not-a-cidr"},
		{TunFD: 10, StateDir: stateDir, TunAddress: "198.18.0.1/31"},
		{TunFD: 10, StateDir: stateDir, TunAddress: "2001:db8::1/64"},
	} {
		c := bad
		if err := r.Start(&c, p); err == nil {
			t.Errorf("case %d: expected validation error", i)
		}
	}
}

func TestRunnerLifecycleAndParams(t *testing.T) {
	base := t.TempDir()
	stateDir := filepath.Join(base, "state")
	now := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)

	var gotEngCfg engine.Config
	rt := &fakeRuntime{dropped: 3}
	snap := &fakeStatus{
		primary: "p1",
		snap: agent.Snapshot{
			Paths: []path.Info{
				{Path: "p1", Verified: true, State: path.Healthy},
			},
		},
	}

	r := NewRunner()
	r.now = func() time.Time { return now }
	r.loadConfig = func(sd, pf string, _ func() time.Time) (*loadedConfig, error) {
		if sd != stateDir {
			t.Errorf("loadConfig stateDir = %q, want %q", sd, stateDir)
		}
		if pf != "" {
			t.Errorf("loadConfig pathsFile = %q, want empty", pf)
		}
		return &loadedConfig{file: testPathFile(), bundleSeq: 7}, nil
	}
	r.newRuntime = func(engCfg engine.Config, _ *pathconf.File) (runtimeHandle, statusSource, error) {
		gotEngCfg = engCfg
		return rt, snap, nil
	}

	if st := r.Status(); st.Running || st.State != "stopped" {
		t.Fatalf("initial status = %+v, want stopped", st)
	}

	p := &fakeProtector{}
	cfg := &Config{
		TunFD:     17,
		TunName:   "mvtun0",
		MTU:       1420,
		DNSServer: "198.51.100.53",
		IPv4Only:  true,
		StateDir:  stateDir,
	}
	if err := r.Start(cfg, p); err != nil {
		t.Fatalf("Start: %v", err)
	}
	if !rt.started {
		t.Fatal("runtime was not started")
	}

	// Default cache dir was created under StateDir.
	if info, err := os.Stat(filepath.Join(stateDir, "cache")); err != nil || !info.IsDir() {
		t.Fatalf("default cache dir not created: %v", err)
	}

	// Engine config received TUN fd, gVisor stack, DNS, and Protect callback.
	if gotEngCfg.TUN == nil {
		t.Fatal("engine TUN config is nil")
	}
	if gotEngCfg.TUN.FD != 17 || gotEngCfg.TUN.Name != "mvtun0" || gotEngCfg.TUN.MTU != 1420 {
		t.Fatalf("unexpected TUN config: %+v", gotEngCfg.TUN)
	}
	if gotEngCfg.TUN.Stack != "gvisor" {
		t.Fatalf("TUN stack = %q, want gvisor", gotEngCfg.TUN.Stack)
	}
	if gotEngCfg.TUN.DNSServer != "198.51.100.53" || !gotEngCfg.TUN.IPv4Only {
		t.Fatalf("unexpected DNS config: %+v", gotEngCfg.TUN)
	}
	if gotEngCfg.Protect == nil {
		t.Fatal("engine Protect callback is nil")
	}
	if err := gotEngCfg.Protect(99); err != nil {
		t.Fatalf("Protect(99): %v", err)
	}
	if len(p.fds) != 1 || p.fds[0] != 99 {
		t.Fatalf("protector saw %v, want [99]", p.fds)
	}
	p.err = errors.New("denied")
	if err := gotEngCfg.Protect(100); err == nil {
		t.Fatal("expected Protect error propagation")
	}

	// Double start rejected.
	if err := r.Start(cfg, p); err == nil {
		t.Fatal("expected error on double start")
	}

	// Status reports live metadata and elapsed uptime.
	now = now.Add(42 * time.Second)
	st := r.Status()
	if !st.Running || st.State != "connected" || st.PathID != "p1" || st.Server != "entry-1" || st.Exit != "exit-1" || st.Transport != "socks" || st.BundleSeq != 7 || st.UptimeSeconds != 42 || st.DroppedEvents != 3 {
		t.Fatalf("unexpected status: %+v", st)
	}

	// Stop is clean and idempotent.
	if err := r.Stop(); err != nil {
		t.Fatalf("Stop: %v", err)
	}
	if !rt.stopped {
		t.Fatal("runtime was not shut down")
	}
	if st := r.Status(); st.Running || st.State != "stopped" || st.UptimeSeconds != 0 {
		t.Fatalf("status after stop = %+v, want stopped", st)
	}
	if err := r.Stop(); err != nil {
		t.Fatalf("second Stop: %v", err)
	}
}

func TestRunnerStartFailureAndDefaults(t *testing.T) {
	base := t.TempDir()
	stateDir := filepath.Join(base, "state")
	cacheDir := filepath.Join(base, "cache")

	var gotEngCfg engine.Config
	rt := &fakeRuntime{startErr: errors.New("boom")}
	r := NewRunner()
	r.loadConfig = func(string, string, func() time.Time) (*loadedConfig, error) {
		return &loadedConfig{file: testPathFile()}, nil
	}
	r.newRuntime = func(engCfg engine.Config, _ *pathconf.File) (runtimeHandle, statusSource, error) {
		gotEngCfg = engCfg
		return rt, &fakeStatus{}, nil
	}

	err := r.Start(&Config{TunFD: 5, StateDir: stateDir, CacheDir: cacheDir}, &fakeProtector{})
	if err == nil {
		t.Fatal("expected Start error")
	}
	if !rt.stopped {
		t.Fatal("failed Start did not shut down runtime")
	}
	if gotEngCfg.TUN.DNSServer != "1.1.1.1" || gotEngCfg.TUN.Address.String() != "198.18.0.1/29" {
		t.Fatalf("unexpected defaults: %+v", gotEngCfg.TUN)
	}
	if info, err := os.Stat(cacheDir); err != nil || !info.IsDir() {
		t.Fatalf("explicit cache dir not created: %v", err)
	}
	st := r.Status()
	if st.Running || st.State != "error" || st.LastError != "boom" {
		t.Fatalf("status after failed Start = %+v", st)
	}
}

func TestRunnerMissingBundle(t *testing.T) {
	r := NewRunner()
	err := r.Start(&Config{TunFD: 5, StateDir: t.TempDir()}, &fakeProtector{})
	if err == nil {
		t.Fatal("expected error when no active bundle exists")
	}
}

func TestRunnerPathsFile(t *testing.T) {
	base := t.TempDir()
	pathsFile := filepath.Join(base, "paths.json")
	raw, err := json.Marshal(testPathFile())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(pathsFile, raw, 0o600); err != nil {
		t.Fatal(err)
	}

	r := NewRunner()
	rt := &fakeRuntime{}
	r.newRuntime = func(engine.Config, *pathconf.File) (runtimeHandle, statusSource, error) {
		return rt, &fakeStatus{}, nil
	}
	if err := r.Start(&Config{TunFD: 5, StateDir: filepath.Join(base, "state"), PathsFile: pathsFile}, &fakeProtector{}); err != nil {
		t.Fatalf("Start with PathsFile: %v", err)
	}
	if err := r.Stop(); err != nil {
		t.Fatalf("Stop: %v", err)
	}
}

func waitFor(t *testing.T, ch <-chan struct{}, label string) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(5 * time.Second):
		t.Fatalf("timed out waiting for %s", label)
	}
}

type blockingRuntime struct {
	fakeRuntime
	onStart func()
}

func (b *blockingRuntime) Start() error {
	if b.onStart != nil {
		b.onStart()
	}
	return b.fakeRuntime.Start()
}

func TestRunnerStopDuringStartLoadConfig(t *testing.T) {
	base := t.TempDir()
	stateDir := filepath.Join(base, "state")

	inLoad := make(chan struct{})
	releaseLoad := make(chan struct{})
	runtimeCreated := false

	r := NewRunner()
	r.loadConfig = func(string, string, func() time.Time) (*loadedConfig, error) {
		close(inLoad)
		<-releaseLoad
		return &loadedConfig{file: testPathFile()}, nil
	}
	r.newRuntime = func(engine.Config, *pathconf.File) (runtimeHandle, statusSource, error) {
		runtimeCreated = true
		return &fakeRuntime{}, &fakeStatus{}, nil
	}

	startErrCh := make(chan error, 1)
	go func() {
		startErrCh <- r.Start(&Config{TunFD: 5, StateDir: stateDir}, &fakeProtector{})
	}()

	waitFor(t, inLoad, "loadConfig entry")

	stopErrCh := make(chan error, 1)
	go func() {
		stopErrCh <- r.Stop()
	}()

	// Wait briefly for Stop to enter stopping state before releasing loadConfig.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if r.Status().State == stateStopping {
			break
		}
		time.Sleep(time.Millisecond)
	}
	if got := r.Status().State; got != stateStopping {
		close(releaseLoad)
		t.Fatalf("status while stopping during loadConfig = %q, want %q", got, stateStopping)
	}

	close(releaseLoad)

	if err := <-stopErrCh; err != nil {
		t.Fatalf("Stop: %v", err)
	}
	if err := <-startErrCh; err == nil {
		t.Fatal("expected Start error after Stop during Start")
	}
	if runtimeCreated {
		t.Fatal("newRuntime must not be called after Stop during loadConfig")
	}
	if st := r.Status(); st.Running || st.State != stateStopped || st.LastError != "" {
		t.Fatalf("status after canceled Start = %+v, want stopped without error", st)
	}

	// Runner can be started cleanly afterwards.
	rt := &fakeRuntime{}
	r.loadConfig = func(string, string, func() time.Time) (*loadedConfig, error) {
		return &loadedConfig{file: testPathFile()}, nil
	}
	r.newRuntime = func(engine.Config, *pathconf.File) (runtimeHandle, statusSource, error) {
		return rt, &fakeStatus{}, nil
	}
	if err := r.Start(&Config{TunFD: 6, StateDir: stateDir}, &fakeProtector{}); err != nil {
		t.Fatalf("restart after canceled Start: %v", err)
	}
	if err := r.Stop(); err != nil {
		t.Fatalf("final Stop: %v", err)
	}
}

func TestRunnerStopDuringStartNewRuntime(t *testing.T) {
	base := t.TempDir()
	stateDir := filepath.Join(base, "state")

	inNew := make(chan struct{})
	releaseNew := make(chan struct{})
	rt := &fakeRuntime{}

	r := NewRunner()
	r.loadConfig = func(string, string, func() time.Time) (*loadedConfig, error) {
		return &loadedConfig{file: testPathFile()}, nil
	}
	r.newRuntime = func(engine.Config, *pathconf.File) (runtimeHandle, statusSource, error) {
		close(inNew)
		<-releaseNew
		return rt, &fakeStatus{}, nil
	}

	startErrCh := make(chan error, 1)
	go func() {
		startErrCh <- r.Start(&Config{TunFD: 5, StateDir: stateDir}, &fakeProtector{})
	}()

	waitFor(t, inNew, "newRuntime entry")

	stopErrCh := make(chan error, 1)
	go func() {
		stopErrCh <- r.Stop()
	}()

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if r.Status().State == stateStopping {
			break
		}
		time.Sleep(time.Millisecond)
	}
	if got := r.Status().State; got != stateStopping {
		close(releaseNew)
		t.Fatalf("status while stopping during newRuntime = %q, want %q", got, stateStopping)
	}

	close(releaseNew)

	if err := <-stopErrCh; err != nil {
		t.Fatalf("Stop: %v", err)
	}
	if !rt.stopped {
		t.Fatal("runtime created before cancel was not shut down before Stop returned")
	}
	if rt.started {
		t.Fatal("runtime must not be started after Stop during newRuntime")
	}
	if err := <-startErrCh; err == nil {
		t.Fatal("expected Start error after Stop during newRuntime")
	}
	if st := r.Status(); st.Running || st.State != stateStopped || st.LastError != "" {
		t.Fatalf("status after canceled Start = %+v, want stopped without error", st)
	}
}

func TestRunnerStopDuringStartRuntimeStart(t *testing.T) {
	base := t.TempDir()
	stateDir := filepath.Join(base, "state")

	inStart := make(chan struct{})
	releaseStart := make(chan struct{})
	rt := &blockingRuntime{
		onStart: func() {
			close(inStart)
			<-releaseStart
		},
	}

	r := NewRunner()
	r.loadConfig = func(string, string, func() time.Time) (*loadedConfig, error) {
		return &loadedConfig{file: testPathFile()}, nil
	}
	r.newRuntime = func(engine.Config, *pathconf.File) (runtimeHandle, statusSource, error) {
		return rt, &fakeStatus{}, nil
	}

	startErrCh := make(chan error, 1)
	go func() {
		startErrCh <- r.Start(&Config{TunFD: 5, StateDir: stateDir}, &fakeProtector{})
	}()

	waitFor(t, inStart, "runtime.Start entry")

	stopErrCh := make(chan error, 1)
	go func() {
		stopErrCh <- r.Stop()
	}()

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if r.Status().State == stateStopping {
			break
		}
		time.Sleep(time.Millisecond)
	}
	if got := r.Status().State; got != stateStopping {
		close(releaseStart)
		t.Fatalf("status while stopping during rt.Start = %q, want %q", got, stateStopping)
	}

	close(releaseStart)

	if err := <-stopErrCh; err != nil {
		t.Fatalf("Stop: %v", err)
	}
	if !rt.stopped {
		t.Fatal("runtime was not shut down before Stop returned")
	}
	if err := <-startErrCh; err == nil {
		t.Fatal("expected Start error after Stop during rt.Start")
	}
	if st := r.Status(); st.Running || st.State != stateStopped || st.LastError != "" {
		t.Fatalf("status after canceled Start = %+v, want stopped without error", st)
	}

	// Subsequent Start succeeds.
	rt2 := &fakeRuntime{}
	r.newRuntime = func(engine.Config, *pathconf.File) (runtimeHandle, statusSource, error) {
		return rt2, &fakeStatus{}, nil
	}
	if err := r.Start(&Config{TunFD: 6, StateDir: stateDir}, &fakeProtector{}); err != nil {
		t.Fatalf("restart after canceled Start: %v", err)
	}
	if !rt2.started {
		t.Fatal("second runtime was not started")
	}
	if err := r.Stop(); err != nil {
		t.Fatalf("final Stop: %v", err)
	}
}

func TestRunnerStopDuringStartShutdownError(t *testing.T) {
	base := t.TempDir()
	stateDir := filepath.Join(base, "state")

	inStart := make(chan struct{})
	releaseStart := make(chan struct{})
	wantErr := errors.New("shutdown failed")
	rt := &blockingRuntime{
		fakeRuntime: fakeRuntime{stopErr: wantErr},
		onStart: func() {
			close(inStart)
			<-releaseStart
		},
	}

	r := NewRunner()
	r.loadConfig = func(string, string, func() time.Time) (*loadedConfig, error) {
		return &loadedConfig{file: testPathFile()}, nil
	}
	r.newRuntime = func(engine.Config, *pathconf.File) (runtimeHandle, statusSource, error) {
		return rt, &fakeStatus{}, nil
	}

	startErrCh := make(chan error, 1)
	go func() {
		startErrCh <- r.Start(&Config{TunFD: 5, StateDir: stateDir}, &fakeProtector{})
	}()

	waitFor(t, inStart, "runtime.Start entry")

	stopErrCh := make(chan error, 1)
	go func() {
		stopErrCh <- r.Stop()
	}()

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if r.Status().State == stateStopping {
			break
		}
		time.Sleep(time.Millisecond)
	}
	if got := r.Status().State; got != stateStopping {
		close(releaseStart)
		t.Fatalf("status while stopping = %q, want %q", got, stateStopping)
	}

	close(releaseStart)

	if err := <-stopErrCh; !errors.Is(err, wantErr) {
		t.Fatalf("Stop err = %v, want %v", err, wantErr)
	}
	if err := <-startErrCh; err == nil {
		t.Fatal("expected Start error after Stop during rt.Start")
	}
	if st := r.Status(); st.Running || st.State != stateError || st.LastError != "shutdown failed" {
		t.Fatalf("status after failed shutdown = %+v, want error", st)
	}
}

func TestRunnerStopDuringStartLoadConfigError(t *testing.T) {
	base := t.TempDir()
	stateDir := filepath.Join(base, "state")

	inLoad := make(chan struct{})
	releaseLoad := make(chan struct{})
	wantErr := errors.New("load failed")

	r := NewRunner()
	r.loadConfig = func(string, string, func() time.Time) (*loadedConfig, error) {
		close(inLoad)
		<-releaseLoad
		return nil, wantErr
	}

	startErrCh := make(chan error, 1)
	go func() {
		startErrCh <- r.Start(&Config{TunFD: 5, StateDir: stateDir}, &fakeProtector{})
	}()

	waitFor(t, inLoad, "loadConfig entry")

	stopErrCh := make(chan error, 1)
	go func() {
		stopErrCh <- r.Stop()
	}()

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if r.Status().State == stateStopping {
			break
		}
		time.Sleep(time.Millisecond)
	}
	if got := r.Status().State; got != stateStopping {
		close(releaseLoad)
		t.Fatalf("status while stopping = %q, want %q", got, stateStopping)
	}

	close(releaseLoad)

	if err := <-stopErrCh; err != nil {
		t.Fatalf("Stop: %v", err)
	}
	if err := <-startErrCh; !errors.Is(err, wantErr) {
		t.Fatalf("Start err = %v, want %v", err, wantErr)
	}
	if st := r.Status(); st.Running || st.State != stateStopped || st.LastError != "" {
		t.Fatalf("status after canceled failed load = %+v, want stopped without error", st)
	}
}

func TestRunnerStopDuringStartRuntimeStartAndShutdownError(t *testing.T) {
	base := t.TempDir()
	stateDir := filepath.Join(base, "state")

	inStart := make(chan struct{})
	releaseStart := make(chan struct{})
	startErr := errors.New("start boom")
	stopErr := errors.New("shutdown boom")
	rt := &blockingRuntime{
		fakeRuntime: fakeRuntime{startErr: startErr, stopErr: stopErr},
		onStart: func() {
			close(inStart)
			<-releaseStart
		},
	}

	r := NewRunner()
	r.loadConfig = func(string, string, func() time.Time) (*loadedConfig, error) {
		return &loadedConfig{file: testPathFile()}, nil
	}
	r.newRuntime = func(engine.Config, *pathconf.File) (runtimeHandle, statusSource, error) {
		return rt, &fakeStatus{}, nil
	}

	startErrCh := make(chan error, 1)
	go func() {
		startErrCh <- r.Start(&Config{TunFD: 5, StateDir: stateDir}, &fakeProtector{})
	}()

	waitFor(t, inStart, "runtime.Start entry")

	stopErrCh := make(chan error, 1)
	go func() {
		stopErrCh <- r.Stop()
	}()

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if r.Status().State == stateStopping {
			break
		}
		time.Sleep(time.Millisecond)
	}
	if got := r.Status().State; got != stateStopping {
		close(releaseStart)
		t.Fatalf("status while stopping = %q, want %q", got, stateStopping)
	}

	close(releaseStart)

	if err := <-stopErrCh; !errors.Is(err, stopErr) {
		t.Fatalf("Stop err = %v, want %v", err, stopErr)
	}
	if err := <-startErrCh; !errors.Is(err, startErr) {
		t.Fatalf("Start err = %v, want %v", err, startErr)
	}
	if st := r.Status(); st.Running || st.State != stateError || st.LastError != "shutdown boom" {
		t.Fatalf("status after failed start+shutdown = %+v, want error", st)
	}
}

// TestDeriveState exercises deriveState directly: it decides what state the
// Android UI shows the user (connected/connecting/degraded/no_path), so every
// branch gets its own case rather than relying on incidental coverage from
// lifecycle tests (which only ever exercise the single-healthy-verified-path
// case).
func TestDeriveState(t *testing.T) {
	cases := []struct {
		name      string
		infos     []path.Info
		primary   path.PathID
		wantState string
		wantPath  string
	}{
		{
			name:      "no paths at all",
			infos:     nil,
			primary:   "p1",
			wantState: stateNoPath,
			wantPath:  "",
		},
		{
			name: "primary healthy and verified",
			infos: []path.Info{
				{Path: "p1", State: path.Healthy, Verified: true},
			},
			primary:   "p1",
			wantState: stateConnected,
			wantPath:  "p1",
		},
		{
			name: "primary healthy but not yet verified",
			infos: []path.Info{
				{Path: "p1", State: path.Healthy, Verified: false},
			},
			primary:   "p1",
			wantState: stateConnecting,
			wantPath:  "p1",
		},
		{
			name: "primary suspect",
			infos: []path.Info{
				{Path: "p1", State: path.Suspect, Verified: true},
			},
			primary:   "p1",
			wantState: stateDegraded,
			wantPath:  "p1",
		},
		{
			name: "primary recovering",
			infos: []path.Info{
				{Path: "p1", State: path.Recovering, Verified: true},
			},
			primary:   "p1",
			wantState: stateDegraded,
			wantPath:  "p1",
		},
		{
			name: "primary failed, falls back to a healthy verified candidate",
			infos: []path.Info{
				{Path: "p1", State: path.Failed, Verified: true},
				{Path: "p2", State: path.Healthy, Verified: true},
			},
			primary:   "p1",
			wantState: stateConnected,
			wantPath:  "p2",
		},
		{
			name: "primary failed, only an unverified healthy candidate remains",
			infos: []path.Info{
				{Path: "p1", State: path.Failed, Verified: true},
				{Path: "p2", State: path.Healthy, Verified: false},
			},
			primary:   "p1",
			wantState: stateConnecting,
			wantPath:  "p2",
		},
		{
			name: "primary failed, every candidate failed",
			infos: []path.Info{
				{Path: "p1", State: path.Failed, Verified: true},
				{Path: "p2", State: path.Failed, Verified: false},
			},
			primary:   "p1",
			wantState: stateNoPath,
			wantPath:  "",
		},
		{
			name: "primary id unknown falls straight to best candidate",
			infos: []path.Info{
				{Path: "p2", State: path.Healthy, Verified: true},
			},
			primary:   "missing",
			wantState: stateConnected,
			wantPath:  "p2",
		},
		{
			name: "verified suspect candidate preferred over unverified healthy one",
			infos: []path.Info{
				{Path: "p1", State: path.Suspect, Verified: true},
				{Path: "p2", State: path.Healthy, Verified: false},
			},
			primary:   "missing",
			wantState: stateDegraded,
			wantPath:  "p1",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			gotState, gotPath, _ := deriveState(tc.infos, tc.primary)
			if gotState != tc.wantState || gotPath != tc.wantPath {
				t.Fatalf("deriveState() = (%q, %q), want (%q, %q)", gotState, gotPath, tc.wantState, tc.wantPath)
			}
		})
	}
}

// TestSanitizeErr checks the two transformations that keep Status.LastError
// a single short line safe to surface in the Android UI: newlines/repeated
// whitespace collapsed, and a hard cap at maxErrLen.
func TestSanitizeErr(t *testing.T) {
	if got := sanitizeErr(nil); got != "" {
		t.Fatalf("sanitizeErr(nil) = %q, want empty", got)
	}
	if got := sanitizeErr(errors.New("line one\n  line   two")); got != "line one line two" {
		t.Fatalf("sanitizeErr whitespace collapse = %q", got)
	}
	long := errors.New(strings.Repeat("x", maxErrLen+100))
	got := sanitizeErr(long)
	if len(got) != maxErrLen {
		t.Fatalf("sanitizeErr length = %d, want %d", len(got), maxErrLen)
	}
}

// TestRunnerPathMetaExitEqualsEntry checks that a path whose Exit equals its
// Entry (a direct, non-split path) is reported with an empty Exit in Status,
// matching the blanking done when building the paths map in Start.
func TestRunnerPathMetaExitEqualsEntry(t *testing.T) {
	base := t.TempDir()
	stateDir := filepath.Join(base, "state")

	direct := &pathconf.File{
		Version: pathconf.Version,
		Probe:   pathconf.Probe{Target: "192.0.2.1:80"},
		Paths: []pathconf.Entry{
			{
				ID:        "p1",
				Entry:     "entry-1",
				Exit:      "entry-1",
				Transport: "direct",
				Outbound:  json.RawMessage(`{"type":"direct","tag":"x"}`),
			},
		},
	}

	rt := &fakeRuntime{}
	snap := &fakeStatus{
		primary: "p1",
		snap: agent.Snapshot{
			Paths: []path.Info{{Path: "p1", Verified: true, State: path.Healthy}},
		},
	}

	r := NewRunner()
	r.loadConfig = func(string, string, func() time.Time) (*loadedConfig, error) {
		return &loadedConfig{file: direct}, nil
	}
	r.newRuntime = func(engine.Config, *pathconf.File) (runtimeHandle, statusSource, error) {
		return rt, snap, nil
	}

	if err := r.Start(&Config{TunFD: 5, StateDir: stateDir}, &fakeProtector{}); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer func() { _ = r.Stop() }()

	st := r.Status()
	if st.Server != "entry-1" || st.Exit != "" {
		t.Fatalf("status = %+v, want Exit blanked for a direct path", st)
	}
}

func assertClosedTelemetrySession(t *testing.T, stateDir string) {
	t.Helper()
	telDir := filepath.Join(stateDir, "telemetry")
	recs, torn, err := telemetry.ReadDir(telDir)
	if err != nil {
		t.Fatalf("telemetry.ReadDir: %v", err)
	}
	if torn != 0 {
		t.Fatalf("telemetry torn lines = %d, want 0", torn)
	}
	tail, ok, err := telemetry.LastSessionInfo(telDir)
	if err != nil {
		t.Fatalf("telemetry.LastSessionInfo: %v", err)
	}
	if !ok {
		t.Fatal("expected telemetry session record, got none")
	}
	if !tail.Closed || tail.DownReason != telemetry.DownUser {
		t.Fatalf("telemetry tail = %+v, want Closed=true DownReason=%q", tail, telemetry.DownUser)
	}
	var sawUp, sawDown bool
	for _, rec := range recs {
		if rec.SessionID != tail.SessionID {
			continue
		}
		switch rec.Kind {
		case telemetry.KindSessionUp:
			sawUp = true
		case telemetry.KindSessionDown:
			sawDown = true
		}
	}
	if !sawUp || !sawDown {
		t.Fatalf("telemetry session %s missing events: sawUp=%v sawDown=%v (records=%d)",
			tail.SessionID, sawUp, sawDown, len(recs))
	}
}

// TestRunnerStopRacingStartWritesSessionDown verifies that Stop racing Start
// right around publishing running=true and opening the telemetry recorder
// always closes the telemetry session with session.down.
func TestRunnerStopRacingStartWritesSessionDown(t *testing.T) {
	t.Run("after_publish_before_updater_launch", func(t *testing.T) {
		f := newBundleFixture(t)
		stateDir := filepath.Join(t.TempDir(), "state")
		devPub, err := enroll.GenerateKey(stateDir, false)
		if err != nil {
			t.Fatal(err)
		}
		_, tok := f.token(t)
		_, auth, setBundle := startTestAuthority(t, f, tok, devPub)
		setBundle(f.makeBundle(t, devPub, bundleBuildOpts{seq: 1, entryByte: 10}), 1)
		if _, err := enroll.NewManager(stateDir).Enroll(context.Background(), &enroll.Invite{
			Version:     enroll.InviteVersion,
			NetworkID:   hex.EncodeToString(f.netID[:]),
			DeviceID:    hex.EncodeToString(f.deviceID),
			BundleToken: tok,
			Authorities: []enroll.Authority{auth},
		}, false); err != nil {
			t.Fatalf("Enroll: %v", err)
		}

		inMakeManager := make(chan struct{})
		releaseMakeManager := make(chan struct{})
		var makeOnce sync.Once
		rt := newOrderedStopRuntime(nil)

		r := NewRunner()
		r.newRuntime = func(engine.Config, *pathconf.File) (runtimeHandle, statusSource, error) {
			return rt, &fakeStatus{}, nil
		}
		r.newManager = func(sd string) *enroll.Manager {
			makeOnce.Do(func() { close(inMakeManager) })
			<-releaseMakeManager
			return enroll.NewManager(sd)
		}

		startErrCh := make(chan error, 1)
		go func() {
			startErrCh <- r.Start(&Config{TunFD: 5, StateDir: stateDir}, &fakeProtector{})
		}()

		// Pause Start immediately after running=true is published.
		waitFor(t, inMakeManager, "makeManager entry after publish")
		if !r.Status().Running {
			close(releaseMakeManager)
			t.Fatal("expected Running=true once Start reached updater setup")
		}

		stopErrCh := make(chan error, 1)
		go func() {
			stopErrCh <- r.Stop()
		}()

		// Wait until Stop has taken ownership of the running session and shut
		// down the runtime, then let Start finish launching the updater goroutine.
		waitFor(t, rt.shutdownDone, "Stop runtime shutdown")
		close(releaseMakeManager)

		if err := <-startErrCh; err != nil {
			t.Fatalf("Start: %v", err)
		}
		if err := <-stopErrCh; err != nil {
			t.Fatalf("Stop: %v", err)
		}
		assertClosedTelemetrySession(t, stateDir)
	})

	t.Run("during_telemetry_open", func(t *testing.T) {
		stateDir := filepath.Join(t.TempDir(), "state")

		inOpenTel := make(chan struct{})
		releaseOpenTel := make(chan struct{})
		rt := newOrderedStopRuntime(nil)

		r := NewRunner()
		r.loadConfig = func(string, string, func() time.Time) (*loadedConfig, error) {
			return &loadedConfig{file: testPathFile()}, nil
		}
		r.newRuntime = func(engine.Config, *pathconf.File) (runtimeHandle, statusSource, error) {
			return rt, &fakeStatus{}, nil
		}
		r.openTelemetry = func(cfg telemetry.Config) (*telemetry.Recorder, error) {
			rec, err := telemetry.Open(cfg)
			close(inOpenTel)
			<-releaseOpenTel
			return rec, err
		}

		startErrCh := make(chan error, 1)
		go func() {
			startErrCh <- r.Start(&Config{TunFD: 5, StateDir: stateDir}, &fakeProtector{})
		}()

		waitFor(t, inOpenTel, "openTelemetry entry")

		stopErrCh := make(chan error, 1)
		go func() {
			stopErrCh <- r.Stop()
		}()

		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			if r.Status().State == stateStopping {
				break
			}
			time.Sleep(time.Millisecond)
		}
		if got := r.Status().State; got != stateStopping {
			close(releaseOpenTel)
			t.Fatalf("status while stopping during openTelemetry = %q, want %q", got, stateStopping)
		}

		close(releaseOpenTel)

		if err := <-stopErrCh; err != nil {
			t.Fatalf("Stop: %v", err)
		}
		if err := <-startErrCh; !errors.Is(err, errStartCanceled) {
			t.Fatalf("Start err = %v, want %v", err, errStartCanceled)
		}
		assertClosedTelemetrySession(t, stateDir)
	})
}

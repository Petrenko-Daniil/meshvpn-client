// Package androidvpn is the Go entry point called by an Android app's
// VpnService. It carries no NDK, cgo, or gomobile dependency and exposes only
// gomobile-bindable types so it can be wrapped directly with `gomobile bind`
// when Android packaging is added.
package androidvpn

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"meshvpn.local/client/agent"
	"meshvpn.local/client/engine"
	"meshvpn.local/client/enroll"
	"meshvpn.local/client/pathconf"
	"meshvpn.local/client/telemetry"
	"meshvpn.local/core/path"
)

const (
	defaultTunAddress = "198.18.0.1/29"
	defaultDNSServer  = "1.1.1.1"
	defaultLogLevel   = "warn"
	maxTunNameLen     = 15
	maxErrLen         = 512
	dirPerm           = 0o700

	stateStarting   = "starting"
	stateConnecting = "connecting"
	stateConnected  = "connected"
	stateDegraded   = "degraded"
	stateNoPath     = "no_path"
	stateStopping   = "stopping"
	stateStopped    = "stopped"
	stateError      = "error"
)

var (
	errStartCanceled = errors.New("androidvpn: start canceled")
	errStopping      = errors.New("androidvpn: still stopping previous session")
	errStopTimeout   = errors.New("androidvpn: timed out waiting for bundle update to stop")
)

// Protector is implemented by Android's VpnService (wrapping
// VpnService.protect(fd)) to exempt outbound engine sockets from the VPN
// routes so tunnel traffic does not loop back into the TUN.
type Protector interface {
	Protect(fd int32) error
}

// Config holds parameters supplied by the Android app to start a VPN session.
// All fields use gomobile-bindable types.
type Config struct {
	// TunFD is the file descriptor returned by VpnService.Builder.establish().
	// It must be > 0. The engine duplicates TunFD and closes only its own copy;
	// the caller retains ownership of TunFD.
	TunFD int32
	// TunName is an optional interface name label (at most 15 bytes).
	TunName string
	// TunAddress is the IPv4 address/prefix of the TUN interface (CIDR).
	// Defaults to "198.18.0.1/29".
	TunAddress string
	// MTU of the TUN interface; 0 uses the engine default.
	MTU int32
	// DNSServer is the upstream resolver reached through the tunnel
	// (DNS over TCP, host[:port]). Defaults to "1.1.1.1".
	DNSServer string
	// IPv4Only answers AAAA queries with empty responses when true.
	IPv4Only bool
	// StateDir is the writable app-private directory containing the enrolled
	// bundle, device key, and state. Required.
	StateDir string
	// CacheDir is the writable app-private directory for ephemeral cache files.
	// Defaults to filepath.Join(StateDir, "cache").
	CacheDir string
	// PathsFile optionally loads a legacy v0 paths.json instead of the active
	// enrolled bundle in StateDir.
	PathsFile string
	// LogLevel is the engine log level (default "warn").
	LogLevel string
	// DisableAutoUpdate disables background signed-bundle polling when true.
	// By default background updates run whenever enrolled with authorities and
	// PathsFile is empty.
	DisableAutoUpdate bool
	// UpdateIntervalSeconds overrides the background bundle poll interval in
	// seconds. Zero uses enroll.DefaultUpdateInterval (5 minutes).
	UpdateIntervalSeconds int64
}

// Status is a secret-free snapshot of the current VPN session state.
// All fields use gomobile-bindable types.
type Status struct {
	State         string
	Running       bool
	PathID        string
	Server        string
	Exit          string
	Transport     string
	PathState     string
	LastError     string
	BundleSeq     int64
	UptimeSeconds int64
	DroppedEvents int64
}

type pathMeta struct {
	entry     string
	exit      string
	transport string
}

type loadedConfig struct {
	file      *pathconf.File
	bundleSeq uint64
}

type runtimeHandle interface {
	Start() error
	Shutdown() error
	Dropped() uint64
	SetPaths(ctx context.Context, cands []path.Candidate, rebuild []path.PathID) error
	ControlAddr() string
}

type engineRuntime struct {
	eng   *engine.Engine
	agent *agent.Agent
}

func (rt *engineRuntime) Start() error {
	if err := rt.eng.Start(); err != nil {
		return err
	}
	if err := rt.agent.Start(rt.eng); err != nil {
		_ = rt.eng.Shutdown()
		return err
	}
	return nil
}

func (rt *engineRuntime) Shutdown() error {
	rt.agent.Stop()
	return rt.eng.Shutdown()
}

func (rt *engineRuntime) Dropped() uint64 { return rt.eng.Dropped() }

func (rt *engineRuntime) SetPaths(ctx context.Context, cands []path.Candidate, rebuild []path.PathID) error {
	return rt.agent.SetPaths(ctx, cands, rebuild)
}

func (rt *engineRuntime) ControlAddr() string { return rt.eng.ControlAddr() }

type statusSource interface {
	Snapshot() agent.Snapshot
	Primary(key string) path.PathID
}

type startFlight struct {
	done chan struct{}
	err  error
}

type stopFlight struct {
	done chan struct{}
	err  error
}

// Runner manages one in-process MeshVPN client session for Android VpnService.
type Runner struct {
	newRuntime    func(engine.Config, *pathconf.File) (runtimeHandle, statusSource, error)
	loadConfig    func(stateDir, pathsFile string, now func() time.Time) (*loadedConfig, error)
	now           func() time.Time
	newManager    func(stateDir string) *enroll.Manager
	openTelemetry func(telemetry.Config) (*telemetry.Recorder, error)
	updaterClock  enroll.UpdaterClock
	updateJitter  time.Duration
	stopTimeout   time.Duration

	mu            sync.Mutex
	state         string
	running       bool
	stopRequested bool
	starting      *startFlight
	stopping      *stopFlight
	startedAt     time.Time
	lastError     string
	bundleSeq     uint64
	paths         map[path.PathID]pathMeta
	rt            runtimeHandle
	snap          statusSource
	recorder      *telemetry.Recorder

	stateDir      string
	fromBundle    bool
	live          *liveConfig
	applier       *bundleApplier
	fallback      []enroll.Channel
	sessionCtx    context.Context
	sessionCancel context.CancelFunc
	sessionWG     *sync.WaitGroup
}

// NewRunner returns a stopped Runner configured with the default embedded
// engine and bundle loader.
func NewRunner() *Runner {
	return &Runner{
		newRuntime: defaultNewRuntime,
		loadConfig: defaultLoadConfig,
		now:        time.Now,
		state:      stateStopped,
	}
}

func defaultNewRuntime(engCfg engine.Config, cfg *pathconf.File) (runtimeHandle, statusSource, error) {
	a := agent.New(agent.Config{}, cfg.Candidates())
	engCfg.Decider = a.Decider()
	if engCfg.Resolver == nil {
		engCfg.Resolver = cfg.MarkedResolver(0)
	}
	if engCfg.ProbeTarget == "" {
		engCfg.ProbeTarget = cfg.Probe.Target
	}
	if engCfg.ProbeTargetFor == nil {
		engCfg.ProbeTargetFor = cfg.ProbeTargetOf
	}
	if engCfg.ProbeLightPath == "" {
		engCfg.ProbeLightPath = cfg.Probe.LightPath
	}
	if engCfg.ProbeDeepPath == "" {
		engCfg.ProbeDeepPath = cfg.Probe.DeepPath
	}
	eng, err := engine.New(engCfg)
	if err != nil {
		return nil, nil, err
	}
	return &engineRuntime{eng: eng, agent: a}, a, nil
}

func defaultLoadConfig(stateDir, pathsFile string, now func() time.Time) (*loadedConfig, error) {
	if pathsFile != "" {
		cfg, err := pathconf.Load(pathsFile)
		if err != nil {
			return nil, err
		}
		return &loadedConfig{file: cfg}, nil
	}
	st := enroll.NewStore(stateDir).WithClock(now)
	if !st.HasActiveBundle() {
		return nil, errors.New("androidvpn: no active enrolled bundle in state directory")
	}
	active, err := st.LoadActiveVerified()
	if err != nil {
		return nil, err
	}
	cfg, err := pathconf.FromBundle(active.Verified.View, active.Verified.Creds, active.NowHLC)
	if err != nil {
		return nil, err
	}
	return &loadedConfig{file: cfg, bundleSeq: active.Verified.Bundle.Seq}, nil
}

type validatedConfig struct {
	tunFD             int
	tunName           string
	tunAddr           netip.Prefix
	mtu               uint32
	dnsServer         string
	ipv4Only          bool
	stateDir          string
	cacheDir          string
	pathsFile         string
	logLevel          string
	disableAutoUpdate bool
	updateInterval    time.Duration
}

func validateConfig(cfg *Config, protector Protector) (*validatedConfig, error) {
	if cfg == nil {
		return nil, errors.New("androidvpn: config is required")
	}
	if protector == nil {
		return nil, errors.New("androidvpn: protector callback is required")
	}
	if cfg.TunFD <= 0 {
		return nil, fmt.Errorf("androidvpn: invalid TUN fd %d", cfg.TunFD)
	}
	if len(cfg.TunName) > maxTunNameLen {
		return nil, fmt.Errorf("androidvpn: TUN name %q exceeds %d bytes", cfg.TunName, maxTunNameLen)
	}
	if cfg.MTU < 0 {
		return nil, fmt.Errorf("androidvpn: invalid MTU %d", cfg.MTU)
	}
	tunAddrStr := strings.TrimSpace(cfg.TunAddress)
	if tunAddrStr == "" {
		tunAddrStr = defaultTunAddress
	}
	tunAddr, err := netip.ParsePrefix(tunAddrStr)
	if err != nil || !tunAddr.Addr().Is4() || tunAddr.Bits() > 30 {
		return nil, fmt.Errorf("androidvpn: invalid TUN address %q (need IPv4 CIDR /30 or shorter)", tunAddrStr)
	}
	dnsServer := strings.TrimSpace(cfg.DNSServer)
	if dnsServer == "" {
		dnsServer = defaultDNSServer
	}
	stateDir := strings.TrimSpace(cfg.StateDir)
	if stateDir == "" {
		return nil, errors.New("androidvpn: state directory is required")
	}
	cacheDir := strings.TrimSpace(cfg.CacheDir)
	if cacheDir == "" {
		cacheDir = filepath.Join(stateDir, "cache")
	}
	logLevel := strings.TrimSpace(cfg.LogLevel)
	if logLevel == "" {
		logLevel = defaultLogLevel
	}
	if cfg.UpdateIntervalSeconds < 0 {
		return nil, fmt.Errorf("androidvpn: invalid update interval %d", cfg.UpdateIntervalSeconds)
	}
	if cfg.UpdateIntervalSeconds > math.MaxInt64/int64(time.Second) {
		return nil, fmt.Errorf("androidvpn: update interval %d overflows duration", cfg.UpdateIntervalSeconds)
	}
	return &validatedConfig{
		tunFD:             int(cfg.TunFD),
		tunName:           cfg.TunName,
		tunAddr:           tunAddr,
		mtu:               uint32(cfg.MTU),
		dnsServer:         dnsServer,
		ipv4Only:          cfg.IPv4Only,
		stateDir:          stateDir,
		cacheDir:          cacheDir,
		pathsFile:         strings.TrimSpace(cfg.PathsFile),
		logLevel:          logLevel,
		disableAutoUpdate: cfg.DisableAutoUpdate,
		updateInterval:    time.Duration(cfg.UpdateIntervalSeconds) * time.Second,
	}, nil
}

func ensureDir(dir string) error {
	if err := os.MkdirAll(dir, dirPerm); err != nil {
		return err
	}
	info, err := os.Stat(dir)
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return fmt.Errorf("androidvpn: %q is not a directory", dir)
	}
	return nil
}

// Start validates cfg, protects outbound engine sockets via protector, loads
// the active bundle (or cfg.PathsFile), attaches to cfg.TunFD using the gVisor
// stack, and starts the engine and agent.
func (r *Runner) Start(cfg *Config, protector Protector) error {
	vc, err := validateConfig(cfg, protector)
	if err != nil {
		return err
	}

	r.mu.Lock()
	if r.running || r.state == stateStarting || r.starting != nil {
		r.mu.Unlock()
		return errors.New("androidvpn: already running")
	}
	if r.state == stateStopping || r.stopping != nil {
		r.mu.Unlock()
		return errStopping
	}
	flight := &startFlight{done: make(chan struct{})}
	r.state = stateStarting
	r.lastError = ""
	r.stopRequested = false
	r.starting = flight
	r.mu.Unlock()

	finishLocked := func(state, lastErr string, stopErr error) {
		r.running = false
		r.rt = nil
		r.snap = nil
		r.live = nil
		r.applier = nil
		r.recorder = nil
		r.fallback = nil
		r.sessionCtx = nil
		r.sessionCancel = nil
		r.sessionWG = nil
		r.stateDir = ""
		r.fromBundle = false
		r.startedAt = time.Time{}
		r.state = state
		r.lastError = lastErr
		r.stopRequested = false
		flight.err = stopErr
		r.starting = nil
	}

	finish := func(state, lastErr string, stopErr error) {
		r.mu.Lock()
		finishLocked(state, lastErr, stopErr)
		r.mu.Unlock()
		close(flight.done)
	}

	isStopRequested := func() bool {
		r.mu.Lock()
		stop := r.stopRequested
		r.mu.Unlock()
		return stop
	}

	failWithShutdown := func(err, shutdownErr error) error {
		r.mu.Lock()
		if r.stopRequested {
			if shutdownErr != nil {
				finishLocked(stateError, sanitizeErr(shutdownErr), shutdownErr)
			} else {
				finishLocked(stateStopped, "", nil)
			}
		} else {
			finishLocked(stateError, sanitizeErr(err), nil)
		}
		r.mu.Unlock()
		close(flight.done)
		return err
	}

	fail := func(err error) error {
		return failWithShutdown(err, nil)
	}

	stopCanceled := func(rt runtimeHandle, rec *telemetry.Recorder) error {
		var shutdownErr error
		if rt != nil {
			shutdownErr = rt.Shutdown()
		}
		if rec != nil {
			if recErr := rec.RecordSessionDown(telemetry.DownUser, ""); shutdownErr == nil {
				shutdownErr = recErr
			}
			if recErr := rec.Close(); shutdownErr == nil {
				shutdownErr = recErr
			}
		}
		if shutdownErr != nil {
			finish(stateError, sanitizeErr(shutdownErr), shutdownErr)
			return errStartCanceled
		}
		finish(stateStopped, "", nil)
		return errStartCanceled
	}

	if err := ensureDir(vc.stateDir); err != nil {
		return fail(fmt.Errorf("androidvpn: state dir: %w", err))
	}
	if isStopRequested() {
		return stopCanceled(nil, nil)
	}
	if err := ensureDir(vc.cacheDir); err != nil {
		return fail(fmt.Errorf("androidvpn: cache dir: %w", err))
	}
	if isStopRequested() {
		return stopCanceled(nil, nil)
	}

	loaded, err := r.loadConfig(vc.stateDir, vc.pathsFile, r.now)
	if err != nil {
		return fail(err)
	}
	if loaded == nil || loaded.file == nil {
		return fail(errors.New("androidvpn: empty client config"))
	}
	if isStopRequested() {
		return stopCanceled(nil, nil)
	}

	paths := buildPathMeta(loaded.file)
	live := newLiveConfig(loaded.file)

	engCfg := engine.Config{
		LogLevel:       vc.logLevel,
		Resolver:       live.resolver(),
		ProbeTarget:    loaded.file.Probe.Target,
		ProbeTargetFor: live.probeTargetFor,
		ProbeLightPath: loaded.file.Probe.LightPath,
		ProbeDeepPath:  loaded.file.Probe.DeepPath,
		Protect: func(fd int) error {
			if fd < 0 || fd > math.MaxInt32 {
				return fmt.Errorf("androidvpn: socket fd %d out of int32 range", fd)
			}
			return protector.Protect(int32(fd))
		},
		TUN: &engine.TUNConfig{
			Name:      vc.tunName,
			FD:        vc.tunFD,
			Stack:     "gvisor",
			Address:   vc.tunAddr,
			MTU:       vc.mtu,
			DNSServer: vc.dnsServer,
			IPv4Only:  vc.ipv4Only,
		},
	}
	var tunnelInfo *enroll.TunnelInfo
	hasAuthorities := false
	if vc.pathsFile == "" {
		hasAuthorities = hasConfiguredAuthorities(vc.stateDir, r.now)
		if hasAuthorities {
			if ti, tiErr := enroll.NewTunnelInfo(); tiErr == nil {
				tunnelInfo = ti
				engCfg.Control = &engine.ControlConfig{
					Listen:   "127.0.0.1:0",
					Username: ti.Username,
					Password: ti.Password,
				}
			}
		}
	}

	rt, snap, err := r.newRuntime(engCfg, loaded.file)
	if err != nil {
		return fail(err)
	}
	if isStopRequested() {
		return stopCanceled(rt, nil)
	}
	if err := rt.Start(); err != nil {
		shutdownErr := rt.Shutdown()
		return failWithShutdown(err, shutdownErr)
	}
	if isStopRequested() {
		return stopCanceled(rt, nil)
	}

	var fallback []enroll.Channel
	if tunnelInfo != nil {
		if ctrlAddr := rt.ControlAddr(); ctrlAddr != "" {
			ti := *tunnelInfo
			ti.Proxy = ctrlAddr
			fallback = []enroll.Channel{ti.Channel()}
		}
	}

	applier := &bundleApplier{
		live:       live,
		setter:     rt,
		appliedSeq: loaded.bundleSeq,
		onApplied: func(next *pathconf.File, seq uint64, lastErr string) {
			nextPaths := buildPathMeta(next)
			r.mu.Lock()
			if r.running && r.rt == rt {
				r.paths = nextPaths
				r.bundleSeq = seq
				if lastErr != "" {
					r.lastError = sanitizeErr(errors.New(lastErr))
				} else {
					r.lastError = ""
				}
			}
			r.mu.Unlock()
		},
		onError: func(err error) {
			r.mu.Lock()
			if r.running && r.rt == rt {
				r.lastError = sanitizeErr(err)
			}
			r.mu.Unlock()
		},
	}

	// The recorder is deliberately local to the app-private state directory.
	// Failure to open it must not prevent VPN connectivity.
	// Open and record session.up before publishing running=true so Stop can
	// never observe a running session with a nil recorder and skip session.down.
	var rec *telemetry.Recorder
	openTel := r.openTelemetry
	if openTel == nil {
		openTel = telemetry.Open
	}
	if rRec, recErr := openTel(telemetry.Config{Dir: filepath.Join(vc.stateDir, "telemetry")}); recErr == nil {
		ids := make([]string, 0, len(paths))
		for id := range paths {
			ids = append(ids, string(id))
		}
		if recErr = rRec.RecordSessionUp("android", ids); recErr == nil {
			rec = rRec
		} else {
			_ = rRec.Close()
		}
	}

	sessionCtx, sessionCancel := context.WithCancel(context.Background())
	sessionWG := &sync.WaitGroup{}
	startUpdater := vc.pathsFile == "" && !vc.disableAutoUpdate && hasAuthorities

	r.mu.Lock()
	if r.stopRequested {
		r.mu.Unlock()
		sessionCancel()
		return stopCanceled(rt, rec)
	}
	r.rt = rt
	r.snap = snap
	r.live = live
	r.applier = applier
	r.recorder = rec
	r.paths = paths
	r.bundleSeq = loaded.bundleSeq
	r.stateDir = vc.stateDir
	r.fromBundle = vc.pathsFile == ""
	r.fallback = fallback
	r.sessionCtx = sessionCtx
	r.sessionCancel = sessionCancel
	r.sessionWG = sessionWG
	r.startedAt = r.now().UTC()
	r.running = true
	r.state = stateConnecting
	r.lastError = ""
	r.starting = nil
	if startUpdater {
		sessionWG.Add(1)
	}
	r.mu.Unlock()

	if startUpdater {
		mgr := r.makeManager(vc.stateDir, fallback)
		u := &enroll.Updater{
			Manager:  mgr,
			Apply:    applier.apply,
			Applied:  loaded.bundleSeq,
			Interval: vc.updateInterval,
			Jitter:   updaterJitter(vc.updateInterval, r.updateJitter),
			Backoff:  updaterBackoff(vc.updateInterval),
			Clock:    r.updaterClock,
		}
		go func() {
			defer sessionWG.Done()
			if sessionCtx.Err() != nil {
				return
			}
			u.Run(sessionCtx)
		}()
	}
	close(flight.done)
	return nil
}

// Stop stops the running VPN session cleanly. Calling Stop while Start is in
// progress cancels startup, shuts down any runtime created by Start, and waits
// until shutdown completes. Calling Stop when already stopped is a no-op.
func (r *Runner) Stop() error {
	r.mu.Lock()
	if r.starting != nil {
		flight := r.starting
		r.stopRequested = true
		r.state = stateStopping
		r.mu.Unlock()
		<-flight.done
		return flight.err
	}
	if r.stopping != nil {
		sf := r.stopping
		r.mu.Unlock()
		return r.waitStop(sf)
	}
	if !r.running || r.rt == nil {
		r.mu.Unlock()
		return nil
	}
	rt := r.rt
	rec := r.recorder
	ap := r.applier
	cancel := r.sessionCancel
	wg := r.sessionWG
	sf := &stopFlight{done: make(chan struct{})}
	r.recorder = nil
	r.rt = nil
	r.snap = nil
	r.live = nil
	r.applier = nil
	r.fallback = nil
	r.sessionCtx = nil
	r.sessionCancel = nil
	r.sessionWG = nil
	r.stateDir = ""
	r.fromBundle = false
	r.running = false
	r.state = stateStopping
	r.lastError = ""
	r.stopping = sf
	r.mu.Unlock()

	if ap != nil {
		ap.beginClose()
	}
	if cancel != nil {
		cancel()
	}
	timeout := r.stopTimeout
	if timeout <= 0 {
		timeout = updaterStopTimeout
	}
	deadline := time.Now().Add(timeout)

	finish := func(err error) {
		r.mu.Lock()
		r.startedAt = time.Time{}
		r.stopping = nil
		sf.err = err
		if err != nil {
			r.state = stateError
			r.lastError = sanitizeErr(err)
		} else {
			r.state = stateStopped
			r.lastError = ""
		}
		r.mu.Unlock()
		close(sf.done)
	}

	shutdown := func() {
		err := rt.Shutdown()
		if wg != nil {
			if rem := time.Until(deadline); rem > 0 {
				waitGroupTimeout(wg, rem)
			}
		}
		if rec != nil {
			if recErr := rec.RecordSessionDown(telemetry.DownUser, ""); err == nil {
				err = recErr
			}
			if recErr := rec.Close(); err == nil {
				err = recErr
			}
		}
		finish(err)
	}

	if ap == nil {
		shutdown()
		return sf.err
	}
	if ap.close(timeout, shutdown) {
		return sf.err
	}
	r.mu.Lock()
	if r.stopping == sf {
		r.lastError = sanitizeErr(errStopTimeout)
		r.mu.Unlock()
		return errStopTimeout
	}
	r.mu.Unlock()
	<-sf.done
	return sf.err
}

func (r *Runner) waitStop(sf *stopFlight) error {
	timeout := r.stopTimeout
	if timeout <= 0 {
		timeout = updaterStopTimeout
	}
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-sf.done:
		return sf.err
	case <-timer.C:
		r.mu.Lock()
		if r.stopping == sf {
			r.lastError = sanitizeErr(errStopTimeout)
			r.mu.Unlock()
			return errStopTimeout
		}
		r.mu.Unlock()
		<-sf.done
		return sf.err
	}
}

// Status returns a secret-free snapshot of the runner state.
func (r *Runner) Status() *Status {
	r.mu.Lock()
	st := &Status{
		State:     r.state,
		Running:   r.running,
		LastError: r.lastError,
		BundleSeq: clampInt64(r.bundleSeq),
	}
	if !r.running {
		r.mu.Unlock()
		return st
	}
	startedAt := r.startedAt
	snap := r.snap
	rt := r.rt
	paths := r.paths
	r.mu.Unlock()

	if !startedAt.IsZero() {
		secs := int64(r.now().UTC().Sub(startedAt) / time.Second)
		if secs > 0 {
			st.UptimeSeconds = secs
		}
	}
	if rt != nil {
		st.DroppedEvents = clampInt64(rt.Dropped())
	}
	if snap == nil {
		return st
	}
	s := snap.Snapshot()
	primary := snap.Primary("tcp")
	st.State, st.PathID, st.PathState = deriveState(s.Paths, primary)
	if st.PathID != "" {
		if m, ok := paths[path.PathID(st.PathID)]; ok {
			st.Server = m.entry
			st.Exit = m.exit
			st.Transport = m.transport
		}
	}
	return st
}

func deriveState(infos []path.Info, primary path.PathID) (state, pathID, pathState string) {
	if len(infos) == 0 {
		return stateNoPath, "", ""
	}
	byID := make(map[path.PathID]*path.Info, len(infos))
	for i := range infos {
		byID[infos[i].Path] = &infos[i]
	}
	if p := byID[primary]; p != nil {
		switch p.State {
		case path.Healthy:
			if p.Verified {
				return stateConnected, string(p.Path), p.State.String()
			}
			return stateConnecting, string(p.Path), p.State.String()
		case path.Suspect, path.Recovering:
			return stateDegraded, string(p.Path), p.State.String()
		case path.Failed:
			// Inspect remaining candidates below.
		}
	}
	var best *path.Info
	for i := range infos {
		in := &infos[i]
		if in.State == path.Failed {
			continue
		}
		if best == nil ||
			(in.Verified && !best.Verified) ||
			(in.Verified == best.Verified && in.State == path.Healthy && best.State != path.Healthy) {
			best = in
		}
	}
	if best == nil {
		return stateNoPath, "", ""
	}
	if best.State == path.Healthy {
		if best.Verified {
			return stateConnected, string(best.Path), best.State.String()
		}
		return stateConnecting, string(best.Path), best.State.String()
	}
	return stateDegraded, string(best.Path), best.State.String()
}

func buildPathMeta(cfg *pathconf.File) map[path.PathID]pathMeta {
	if cfg == nil {
		return nil
	}
	paths := make(map[path.PathID]pathMeta, len(cfg.Paths))
	for _, p := range cfg.Paths {
		exit := p.Exit
		if exit == p.Entry {
			exit = ""
		}
		paths[p.ID] = pathMeta{entry: p.Entry, exit: exit, transport: p.Transport}
	}
	return paths
}

func clampInt64(v uint64) int64 {
	if v > math.MaxInt64 {
		return math.MaxInt64
	}
	return int64(v)
}

func sanitizeErr(err error) string {
	if err == nil {
		return ""
	}
	s := strings.Join(strings.Fields(err.Error()), " ")
	if len(s) > maxErrLen {
		return s[:maxErrLen]
	}
	return s
}

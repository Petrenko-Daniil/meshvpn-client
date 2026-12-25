// Package androidvpn is the Go entry point called by an Android app's
// VpnService. It carries no NDK, cgo, or gomobile dependency and exposes only
// gomobile-bindable types so it can be wrapped directly with `gomobile bind`
// when Android packaging is added.
package androidvpn

import (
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

var errStartCanceled = errors.New("androidvpn: start canceled")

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

type statusSource interface {
	Snapshot() agent.Snapshot
	Primary(key string) path.PathID
}

type startFlight struct {
	done chan struct{}
	err  error
}

// Runner manages one in-process MeshVPN client session for Android VpnService.
type Runner struct {
	newRuntime func(engine.Config, *pathconf.File) (runtimeHandle, statusSource, error)
	loadConfig func(stateDir, pathsFile string, now func() time.Time) (*loadedConfig, error)
	now        func() time.Time

	mu            sync.Mutex
	state         string
	running       bool
	stopRequested bool
	starting      *startFlight
	startedAt     time.Time
	lastError     string
	bundleSeq     uint64
	paths         map[path.PathID]pathMeta
	rt            runtimeHandle
	snap          statusSource
	recorder      *telemetry.Recorder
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
	engCfg.Resolver = cfg.MarkedResolver(0)
	engCfg.ProbeTarget = cfg.Probe.Target
	engCfg.ProbeTargetFor = cfg.ProbeTargetOf
	engCfg.ProbeLightPath = cfg.Probe.LightPath
	engCfg.ProbeDeepPath = cfg.Probe.DeepPath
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
	tunFD     int
	tunName   string
	tunAddr   netip.Prefix
	mtu       uint32
	dnsServer string
	ipv4Only  bool
	stateDir  string
	cacheDir  string
	pathsFile string
	logLevel  string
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
	return &validatedConfig{
		tunFD:     int(cfg.TunFD),
		tunName:   cfg.TunName,
		tunAddr:   tunAddr,
		mtu:       uint32(cfg.MTU),
		dnsServer: dnsServer,
		ipv4Only:  cfg.IPv4Only,
		stateDir:  stateDir,
		cacheDir:  cacheDir,
		pathsFile: strings.TrimSpace(cfg.PathsFile),
		logLevel:  logLevel,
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
	if r.running || r.state == stateStarting || r.state == stateStopping || r.starting != nil {
		r.mu.Unlock()
		return errors.New("androidvpn: already running")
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

	stopCanceled := func(rt runtimeHandle) error {
		var shutdownErr error
		if rt != nil {
			shutdownErr = rt.Shutdown()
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
		return stopCanceled(nil)
	}
	if err := ensureDir(vc.cacheDir); err != nil {
		return fail(fmt.Errorf("androidvpn: cache dir: %w", err))
	}
	if isStopRequested() {
		return stopCanceled(nil)
	}

	loaded, err := r.loadConfig(vc.stateDir, vc.pathsFile, r.now)
	if err != nil {
		return fail(err)
	}
	if loaded == nil || loaded.file == nil {
		return fail(errors.New("androidvpn: empty client config"))
	}
	if isStopRequested() {
		return stopCanceled(nil)
	}

	paths := make(map[path.PathID]pathMeta, len(loaded.file.Paths))
	for _, p := range loaded.file.Paths {
		exit := p.Exit
		if exit == p.Entry {
			exit = ""
		}
		paths[p.ID] = pathMeta{entry: p.Entry, exit: exit, transport: p.Transport}
	}

	engCfg := engine.Config{
		LogLevel: vc.logLevel,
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

	rt, snap, err := r.newRuntime(engCfg, loaded.file)
	if err != nil {
		return fail(err)
	}
	if isStopRequested() {
		return stopCanceled(rt)
	}
	if err := rt.Start(); err != nil {
		shutdownErr := rt.Shutdown()
		return failWithShutdown(err, shutdownErr)
	}

	r.mu.Lock()
	if r.stopRequested {
		r.mu.Unlock()
		return stopCanceled(rt)
	}
	r.rt = rt
	r.snap = snap
	r.paths = paths
	r.bundleSeq = loaded.bundleSeq
	r.startedAt = r.now().UTC()
	r.running = true
	r.state = stateConnecting
	r.lastError = ""
	r.starting = nil
	r.mu.Unlock()
	// The recorder is deliberately local to the app-private state directory.
	// Failure to open it must not prevent VPN connectivity.
	if rec, recErr := telemetry.Open(telemetry.Config{Dir: filepath.Join(vc.stateDir, "telemetry")}); recErr == nil {
		ids := make([]string, 0, len(paths))
		for id := range paths {
			ids = append(ids, string(id))
		}
		if recErr = rec.RecordSessionUp("android", ids); recErr == nil {
			r.mu.Lock()
			if r.running && r.rt == rt {
				r.recorder = rec
				rec = nil
			}
			r.mu.Unlock()
		}
		if rec != nil {
			_ = rec.Close()
		}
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
	if !r.running || r.rt == nil {
		r.mu.Unlock()
		return nil
	}
	rt := r.rt
	rec := r.recorder
	r.recorder = nil
	r.rt = nil
	r.snap = nil
	r.running = false
	r.state = stateStopping
	r.mu.Unlock()

	err := rt.Shutdown()
	if rec != nil {
		if recErr := rec.RecordSessionDown(telemetry.DownUser, ""); err == nil {
			err = recErr
		}
		if recErr := rec.Close(); err == nil {
			err = recErr
		}
	}

	r.mu.Lock()
	r.startedAt = time.Time{}
	if err != nil {
		r.state = stateError
		r.lastError = sanitizeErr(err)
	} else {
		r.state = stateStopped
	}
	r.mu.Unlock()
	return err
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

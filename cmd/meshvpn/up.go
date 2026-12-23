package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"runtime"
	"strings"
	"time"

	"meshvpn.local/client/agent"
	"meshvpn.local/client/engine"
	"meshvpn.local/client/enroll"
	"meshvpn.local/client/pathconf"
	"meshvpn.local/client/platform"
	"meshvpn.local/client/rules"
	"meshvpn.local/client/telemetry"
	"meshvpn.local/core/hlc"
	"meshvpn.local/core/path"
)

// sysTimeout bounds every batch of system commands.
const sysTimeout = 30 * time.Second

// upSystem is the OS part of `meshvpn up`: the platform session and what
// the engine needs to know about it. sys_windows.go and sys_other.go
// build it from the OS's flags (sysFlags).
type upSystem struct {
	platform.Session
	tun     string
	tunAddr netip.Prefix
	// mark is the fwmark set on the engine's outer sockets; 0 where the OS
	// has none (Windows routes them by host routes instead).
	mark     uint32
	ipv4Only bool
	// lockAttrs are logged once the kill switch is installed.
	lockAttrs []any
	// dnsMode describes the resolver setup after Attach.
	dnsMode func() string
	// geo is the running geo-split, nil when disabled (always on Windows
	// for now).
	geo *geoSplit
	// allowEndpoints replaces the entry endpoints the kill switch lets
	// out while it is installed (a bundle update); nil where the kill
	// switch cannot change at run time (then bundle updates keep to the
	// fixed entries).
	allowEndpoints func(ctx context.Context, eps []pathconf.Endpoint) error
	// recover re-installs server bypass routes and DNS after a default
	// gateway change or sleep/resume while keeping the kill switch armed.
	recover func(ctx context.Context) error
	// pollGateway returns the active physical IPv4 default gateway outside
	// the TUN (nil where unsupported).
	pollGateway func() (platform.Gateway, error)
	// refreshLAN re-reads the interface subnets into the installed kill
	// switch (`--lan auto`); nil where the LAN set is fixed.
	refreshLAN func(ctx context.Context) error
	// saveBootKillSwitch persists a fail-closed early-boot firewall ruleset
	// (no entry endpoints) so the host stays closed on reboot before `up`
	// starts; nil where unused (Windows uses persistent WFP objects).
	saveBootKillSwitch func(stateDir string) error
	// removeBootKillSwitch removes the early-boot firewall ruleset on clean
	// user stop; nil where unused.
	removeBootKillSwitch func(stateDir string) error
}

// upEngine is the engine as `up` drives it.
type upEngine interface {
	path.Dataplane
	Start() error
	Shutdown() error
	ControlAddr() string
	Dropped() uint64
}

// The parts of `up` that change the host. Replaced in tests.
var (
	newUpSystem = func(sf *sysFlags, eps []pathconf.Endpoint, lan lanSpec, inbound bool, log *slog.Logger) (*upSystem, error) {
		return sf.newSystem(eps, lan, inbound, log)
	}
	newUpEngine = func(cfg engine.Config) (upEngine, error) {
		eng, err := engine.New(cfg)
		if err != nil {
			return nil, err
		}
		return eng, nil
	}
	upLocalAPI = startLocalAPI
)

// upPlan is what one session of `up` runs, built anew for every `connect`.
type upPlan struct {
	cfg          *pathconf.File
	seq          uint64
	softExpiryAt time.Time
	fromBundle   bool
	eps          []pathconf.Endpoint
	sys          *upSystem
	tun          *engine.TUNConfig
}

// cmdUp is the system-wide mode (docs/CLIENT.md §12): kill switch → TUN →
// routing and DNS → path selection, in the foreground until SIGTERM.
//
// A clean stop (SIGINT/SIGTERM) removes everything, opens the network and
// ends the process. A local API disconnect removes the same but keeps the
// process, disconnected, until a `connect` brings a new session up; this is
// not persisted, so every start of `up` connects.
// Any failure after the kill switch is installed leaves it in place
// (fail-closed) until `meshvpn down`; so does kill -9.
func cmdUp(args []string, stderr io.Writer) (retErr error) {
	fs := flag.NewFlagSet("up", flag.ContinueOnError)
	fs.SetOutput(stderr)
	pathsFile := fs.String("paths", defaultPathsFile(), "path config v0 (JSON)")
	bundleFile := fs.String("bundle", "", "signed NetworkBundle file (CBOR); verified before use")
	stateDir := fs.String("state-dir", "", "client state directory (default: platform state dir)")
	networkID := fs.String("network-id", "", "pinned network_id hex (only needed with --bundle before enroll)")
	deviceID := fs.String("device-id", "", "device_id hex (only needed with --bundle before enroll)")
	lan := fs.String("lan", "auto", "subnets reachable outside the tunnel, which also keep their SSH sessions to this host: "+
		"auto (private subnets of this host's interfaces), off, or a comma list of CIDRs that may include auto "+
		"(auto,10.20.0.0/16 adds a routed subnet). Peers outside them, and IPv6, are cut")
	dnsServer := fs.String("dns", "1.1.1.1", "resolver reached through the tunnel (DNS over TCP), host[:port]")
	inbound := fs.Bool("inbound-replies", true, "allow connections opened from outside; on Linux only the --lan subnets can get replies")
	rulesFile := addRulesFlag(fs)
	sf := addSysFlags(fs) // includes the geo-split flags
	kf := addKernelFlags(fs)
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return errors.New("no positional arguments")
	}
	pathsExplicit := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "paths" {
			pathsExplicit = true
		}
	})
	log := newLogger(stderr, *kf.logLevel)
	stateDirPath := resolveStateDir(*stateDir)
	preLockFail := func(err error) error {
		return wrapPreLockError(stateDirPath, err, log)
	}
	if err := sf.validate(); err != nil {
		return preLockFail(err)
	}
	overrideRules, err := loadRulesFile(*rulesFile)
	if err != nil {
		return preLockFail(err)
	}
	opts := upConfigOptions{
		BundleFile:    *bundleFile,
		PathsFile:     *pathsFile,
		PathsExplicit: pathsExplicit,
		StateDir:      stateDirPath,
		NetworkID:     *networkID,
		DeviceID:      *deviceID,
	}
	// prepare reads the configuration and builds the session's parts without
	// changing the host.
	prepare := func() (*upPlan, error) {
		p := &upPlan{
			fromBundle: !pathsExplicit && (opts.BundleFile != "" || enroll.NewStore(stateDirPath).HasActiveBundle()),
			seq:        activeSeq(stateDirPath),
		}
		cfg, cfgSeq, softExpiryAt, err := loadUpConfigMeta(opts, log)
		if err != nil {
			return p, err
		}
		p.cfg, p.softExpiryAt = cfg, softExpiryAt
		if cfgSeq > 0 {
			p.seq = cfgSeq
		}
		if !systemSupported() {
			return p, fmt.Errorf("up is not supported on %s yet", runtime.GOOS)
		}
		if p.eps, err = cfg.Endpoints(); err != nil {
			return p, err
		}
		lanCfg, err := parseLAN(*lan)
		if err != nil {
			return p, err
		}
		// Geo-split lists are read here, before anything changes on the
		// host: a broken list fails the start instead of leaving a
		// half-configured session.
		if p.sys, err = newUpSystem(sf, p.eps, lanCfg, *inbound, log); err != nil {
			return p, err
		}
		p.tun = &engine.TUNConfig{
			Name:      p.sys.tun,
			Address:   p.sys.tunAddr,
			DNSServer: *dnsServer,
			IPv4Only:  p.sys.ipv4Only,
			GeoSplit:  p.sys.geo.engine(),
		}
		return p, engine.ValidateLocalRules(p.tun, overrideRules)
	}
	plan, err := prepare()
	if err != nil {
		if plan.cfg == nil {
			err = preLockFail(err)
			newStatusWriter(stateDirPath, "tun", nil, plan.seq, log).finish(err)
			return err
		}
		return preLockFail(err)
	}

	// Taken first and so released last: whoever gets it next finds this
	// process done with the kill switch. Both are held while disconnected
	// too, so no other `up` or `down` acts under a later `connect`.
	hostLk, err := takeHostLock(hostRoleUp, nil, hostLockWait)
	if err != nil {
		if errors.Is(err, errUpRunning) {
			return upRunningForUpError(stateDirPath)
		}
		return preLockFail(err)
	}
	defer hostLk.release()

	upLk, err := acquireUpLock(stateDirPath)
	if err != nil {
		if errors.Is(err, errUpRunning) {
			return upRunningForUpError(stateDirPath)
		}
		return preLockFail(err)
	}
	defer upLk.release()

	sw := newStatusWriter(stateDirPath, "tun", plan.cfg, plan.seq, log)
	if !plan.softExpiryAt.IsZero() {
		sw.setBundleMeta(plan.seq, plan.softExpiryAt)
	}
	defer func() { sw.finish(retErr) }()

	ctl := newSessionController(sw.snapshot, enroll.NewStore(stateDirPath).HasActiveBundle, plan.fromBundle)
	ctl.imports = newIPCEnrollment(stateDirPath)
	u := &upRun{
		stateDir: stateDirPath, sf: sf, kf: kf, rules: overrideRules,
		log: log, status: sw, ctl: ctl,
	}
	defer u.close()
	s, err := u.start(plan)
	if err != nil {
		var nl notLockedError
		if errors.As(err, &nl) {
			return preLockFail(nl.err)
		}
		return err
	}
	ready := "READY=1\n"
	for {
		ctl.setReady()
		log.Info("up", "tun", s.sys.tun, "address", s.sys.tunAddr.String(), "dns", s.sys.dnsMode(), "paths", len(plan.cfg.Paths))
		notify(log, ready+"STATUS=up")
		ready = ""
		idle, err := u.serve(s)
		if !idle {
			return err
		}
		// A --bundle file is installed by the first session; a later one
		// uses the installed bundle, which updates may have made newer.
		if opts.BundleFile != "" && enroll.NewStore(stateDirPath).HasActiveBundle() {
			opts.BundleFile = ""
		}
		sw.disconnected("")
		ctl.setDisconnected()
		log.Info("disconnected; the network is open until a connect or a restart")
		notify(log, "STATUS=disconnected")

		// Until a session is up again.
		for s = nil; s == nil; {
			sig, reconnect := waitIdle(u.sigs, ctl.connect)
			if !reconnect {
				u.stopIdle(sig, plan.sys)
				return nil
			}
			sw.connecting()
			log.Info("connecting")
			next, err := prepare()
			if err == nil {
				sw.setConfig(next.cfg, next.seq)
				sw.setBundleMeta(next.seq, next.softExpiryAt)
				ctl.setFromBundle(next.fromBundle)
				s, err = u.start(next)
				var nl notLockedError
				if err != nil && !errors.As(err, &nl) {
					// The kill switch is in place: end as a failed
					// start does, for the service manager to restart.
					return err
				}
				if err == nil {
					plan = next
				}
			}
			if err != nil {
				// Nothing was changed on the host: stay disconnected.
				log.Error("connect failed; still disconnected", "err", err.Error())
				sw.disconnected(connectErrorPrefix + err.Error())
				ctl.setDisconnected()
			}
		}
	}
}

// notLockedError is a session start that failed before the kill switch was
// installed: the host is as it was.
type notLockedError struct{ err error }

func (e notLockedError) Error() string { return e.err.Error() }
func (e notLockedError) Unwrap() error { return e.err }

// upRun is what the sessions of one `up` process share.
type upRun struct {
	stateDir string
	sf       *sysFlags
	kf       *kernelFlags
	rules    *rules.RuleSet
	log      *slog.Logger
	status   *statusWriter
	ctl      *sessionController

	// sigs is nil until the first session is up.
	sigs *signalSet
	// stopAPI is nil until the local API was started.
	stopAPI func()
}

func (u *upRun) close() {
	u.closeAPI()
	u.sigs.stop()
}

func (u *upRun) closeAPI() {
	if u.stopAPI != nil {
		u.stopAPI()
		u.stopAPI = nil
	}
}

// upSession is one running session.
type upSession struct {
	sys         *upSystem
	eng         upEngine
	agent       *agent.Agent
	tunnel      *authorityTunnel
	stopLAN     func()
	stopUpdates func()
	stopRecover func()
	closeTel    func()
}

func sysContext() (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.Background(), sysTimeout)
}

// start brings one session up: kill switch, engine, paths, routing. An error
// other than notLockedError leaves the kill switch in place.
func (u *upRun) start(p *upPlan) (_ *upSession, retErr error) {
	s := p.sys
	log, sw := u.log, u.status
	ctx, cancel := sysContext()
	err := s.Lock(ctx)
	cancel()
	if err != nil {
		return nil, notLockedError{err}
	}
	if s.saveBootKillSwitch != nil {
		if berr := s.saveBootKillSwitch(u.stateDir); berr != nil {
			log.Warn("boot kill switch file not saved", "err", berr.Error())
		}
	}
	log.Info("kill switch installed", append(s.lockAttrs, "geo_split", s.geo != nil)...)
	// Started only now so that nothing in the local API can delay the lock.
	if u.stopAPI == nil {
		u.stopAPI = upLocalAPI(sw, u.ctl, log)
	}
	out := &upSession{sys: s, closeTel: func() {}}
	// From here on: with `up` started before DHCP the LAN is still empty,
	// and SSH from it stays cut until the address is picked up.
	out.stopLAN = startLANWatcher(s.refreshLAN, lanPollInterval, sysTimeout, log)
	defer func() {
		if retErr != nil {
			out.stopLAN()
			out.closeTel()
		}
	}()
	if u.rules != nil {
		log.Info("local override rules loaded", "count", u.rules.Len())
	}
	failClosed := func(err error) (*upSession, error) {
		return nil, fmt.Errorf("%w (the kill switch stays; `meshvpn down` opens the network)", err)
	}

	var telCfg *agent.TelemetryConfig
	if rec := openTelemetry(log, *u.kf.telemetryDir); rec != nil {
		out.closeTel = func() { _ = rec.Close() }
		telCfg = &agent.TelemetryConfig{
			Recorder:    rec,
			Mode:        "tun",
			IgnoreIface: s.tun,
		}
	}
	a := u.kf.agent(log, p.cfg, telCfg, sw)
	sw.setAgent(a)
	out.agent = a
	out.tunnel = newAuthorityTunnel(u.stateDir, log)
	live := newLiveConfig(p.cfg)
	eng, err := newUpEngine(engine.Config{
		Control:        out.tunnel.engineConfig(),
		Decider:        a.Decider(),
		Resolver:       live.resolver(s.mark),
		ProbeTarget:    p.cfg.Probe.Target,
		ProbeTargetFor: live.probeTargetFor,
		ProbeLightPath: p.cfg.Probe.LightPath,
		ProbeDeepPath:  p.cfg.Probe.DeepPath,
		DialTimeout:    u.kf.config().DialTimeout,
		SampleInterval: u.kf.config().SampleInterval,
		LogLevel:       *u.kf.logLevel,
		Rules:          u.rules,
		TUN:            p.tun,
	})
	if err != nil {
		return failClosed(err)
	}
	out.eng = eng
	if err := eng.Start(); err != nil {
		_ = eng.Shutdown()
		return failClosed(err)
	}
	// The paths must exist on the engine before routing sends traffic
	// into the TUN.
	if err := a.Start(eng); err != nil {
		_ = eng.Shutdown()
		return failClosed(err)
	}
	ctx, cancel = sysContext()
	err = s.Attach(ctx)
	cancel()
	if err != nil {
		a.Stop()
		_ = eng.Shutdown()
		return failClosed(err)
	}
	sw.refresh()
	out.tunnel.publish(eng, log)
	applier := &bundleApplier{live: live, agent: a, status: sw, log: log}
	if s.allowEndpoints != nil {
		applier.allow = s.allowEndpoints
	} else {
		applier.fixed = p.eps
	}
	out.stopUpdates = startBundleUpdater(bundleUpdaterSetup{
		stateDir: u.stateDir, enabled: p.fromBundle, seq: p.seq,
		tunnel: out.tunnel, applier: applier, log: log,
	})
	out.stopRecover = startNetRecoverer(netRecovererSetup{
		poll: s.pollGateway, recover: s.recover,
		timeout: sysTimeout, status: sw, log: log,
	})
	// Register signal handlers before notifying systemd READY=1 so a
	// reload/stop sent immediately after startup cannot hit the default
	// SIGHUP disposition and kill the daemon while the kill switch is armed.
	if u.sigs == nil {
		u.sigs = watchSignals()
		u.sigs.apiStop = u.ctl.stop
	}
	return out, nil
}

// serve runs the session until a stop and tears it down. idle is true when a
// disconnect removed everything and the process is to stay.
func (u *upRun) serve(s *upSession) (idle bool, err error) {
	log, sw, a := u.log, u.status, s.agent
	defer s.closeTel()
	// Stops the watcher on the error returns below too; stop is idempotent.
	defer s.stopLAN()

	var reload func()
	if geo := s.sys.geo; geo != nil {
		reload = func() {
			if err := geo.reload(log); err != nil {
				sw.setError(geoReloadErrorPrefix + err.Error())
				log.Warn("geo-split reload failed; the previous lists stay", "err", err.Error())
				return
			}
			sw.clearErrorPrefix(geoReloadErrorPrefix)
		}
	}
	sig := waitForSignalSet(u.sigs, log, a, *u.kf.explainLog, sw, reload)
	disconnect := sig == sigDisconnect
	if !disconnect {
		u.ctl.setStopping()
	}

	sw.setState(statusStopping)
	if !disconnect {
		notify(log, "STOPPING=1")
	}
	log.Info("stopping", "signal", signalDetail(sig))
	if !disconnect {
		u.closeAPI()
	}
	s.stopRecover()
	s.stopLAN()
	s.stopUpdates()
	s.tunnel.withdraw(log)
	a.StopWithReason(telemetry.DownSignal, signalDetail(sig))
	dumpSnapshot(log, a, *u.kf.explainLog)
	// Routing first: until the kill switch goes, nothing can leave
	// outside the tunnel while the engine shuts down. On system shutdown
	// or reboot, keep the kill switch armed (and the early-boot file in
	// place) so no traffic leaks before shutdown completes or on next boot.
	keepKillSwitch := shouldKeepKillSwitchOnStop(context.Background(), sig)
	var removeBoot func() error
	if s.sys.removeBootKillSwitch != nil {
		removeBoot = func() error { return s.sys.removeBootKillSwitch(u.stateDir) }
	}
	if err := teardownSession(sysContext, s.sys, s.eng.Shutdown, removeBoot, keepKillSwitch, unlockDespiteCleanupError(sig), log); err != nil {
		return false, err
	}
	log.Info("down", "dropped_events", s.eng.Dropped(), "kill_switch_kept", keepKillSwitch)
	// A disconnect during a system shutdown ends the process like the stop
	// that is about to follow.
	return disconnect && !keepKillSwitch, nil
}

// stopIdle ends a disconnected `up`. Nothing is installed; but when the
// system is going down the early-boot kill switch file is written again (not
// loaded), so that the next boot is closed until `up` has connected.
func (u *upRun) stopIdle(sig os.Signal, last *upSystem) {
	u.ctl.setStopping()
	notify(u.log, "STOPPING=1")
	u.log.Info("stopping", "signal", signalDetail(sig))
	if last.saveBootKillSwitch != nil && shouldKeepKillSwitchOnStop(context.Background(), sig) {
		if err := last.saveBootKillSwitch(u.stateDir); err != nil {
			u.log.Warn("boot kill switch file not saved", "err", err.Error())
		}
	}
}

// wrapPreLockError keeps the early-boot kill switch armed (fail-closed) when
// `meshvpn up` fails before Lock (for example on a broken or rejected config
// or bundle): removing it automatically would leak traffic silently. When a
// non-empty boot kill switch file exists in stateDir, it logs the condition at
// error level and wraps err with exact recovery commands.
func wrapPreLockError(stateDir string, err error, log *slog.Logger) error {
	if err == nil {
		return nil
	}
	bootPath, fallbackCmd, armed := bootKillSwitchRecovery(stateDir)
	if !armed {
		return err
	}
	recoverCmd := "sudo meshvpn down"
	if stateDir != enroll.DefaultStateDir() {
		recoverCmd = fmt.Sprintf("sudo meshvpn down --state-dir %s", stateDir)
	}
	if log != nil {
		log.Error("startup failed before lock; early-boot kill switch stays armed (fail-closed, host remains offline)",
			"err", err.Error(),
			"boot_killswitch", bootPath,
			"recover", recoverCmd,
			"fallback", fallbackCmd,
		)
	}
	return fmt.Errorf("%w (early-boot kill switch %s stays armed to avoid silent leaks; host remains offline until fixed or you run '%s'; fallback: '%s')",
		err, bootPath, recoverCmd, fallbackCmd)
}

// systemStoppingCheck reports whether the OS is currently shutting down or
// rebooting. Overridden in tests.
var systemStoppingCheck = isSystemStopping

func shouldKeepKillSwitchOnStop(ctx context.Context, sig os.Signal) bool {
	if sig == sigShutdown {
		return true
	}
	return systemStoppingCheck(ctx)
}

// unlockDespiteCleanupError reports whether a stop by sig opens the network
// even if routes, DNS or the engine could not be cleaned up. A local API
// disconnect does not: ADR-0039 §7.4 keeps the kill switch on a hard error.
func unlockDespiteCleanupError(sig os.Signal) bool {
	return sig != sigDisconnect
}

func teardownSession(
	ctxFn func() (context.Context, context.CancelFunc),
	sess platform.Session,
	shutdownEngine func() error,
	removeBoot func() error,
	keepKillSwitch bool,
	unlockOnError bool,
	log *slog.Logger,
) error {
	ctx, cancel := ctxFn()
	detachErr := sess.Detach(ctx)
	cancel()
	engErr := shutdownEngine()
	if keepKillSwitch {
		if err := errors.Join(detachErr, engErr); err != nil {
			log.Warn("cleanup error during system shutdown", "err", err.Error())
		}
		log.Info("leaving kill switch armed for system shutdown; run 'meshvpn down' to open the network")
		return nil
	}
	if err := errors.Join(detachErr, engErr); err != nil {
		if !unlockOnError {
			return fmt.Errorf("%w (the kill switch stays; `meshvpn down` opens the network)", err)
		}
		// An explicit user stop must still try to unlock so a localized or
		// stale-route cleanup error cannot leave the host permanently offline.
		log.Warn("detach/shutdown failed during stop; still unlocking kill switch (run 'meshvpn down' to clean leftovers)", "err", err.Error())
	}
	ctx, cancel = ctxFn()
	unlockErr := sess.Unlock(ctx)
	cancel()
	if unlockErr != nil {
		return fmt.Errorf("%w (the kill switch stays; `meshvpn down` opens the network)", errors.Join(detachErr, engErr, unlockErr))
	}
	if removeBoot != nil {
		if berr := removeBoot(); berr != nil {
			log.Warn("boot kill switch file removal failed; run 'meshvpn down'", "err", berr.Error())
		}
	}
	return nil
}

// cmdDown removes whatever `meshvpn up` left: after a clean stop it finds
// nothing; after kill -9 or a failure it removes the kill switch, the
// routing and a stale TUN. Refuses to run while a `meshvpn up` is live. With
// --force it first stops that process: a teardown under a live `up` would be
// undone by it (it re-installs the kill switch).
func cmdDown(args []string, stderr io.Writer) error {
	return runDown(args, stderr, func(ctx context.Context, sf *sysFlags) error {
		return sf.down(ctx)
	})
}

func runDown(args []string, stderr io.Writer, downFn func(context.Context, *sysFlags) error) error {
	fs := flag.NewFlagSet("down", flag.ContinueOnError)
	fs.SetOutput(stderr)
	sf := addSysFlags(fs)
	stateDir := fs.String("state-dir", "", "client state directory (default: platform state dir)")
	telemetryDir := fs.String("telemetry-dir", "", "local flight-recorder ring directory (default: client state dir)")
	force := fs.Bool("force", false, "stop a running meshvpn up first (Linux), and tear down even if the state directory lock is unusable")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return errors.New("no positional arguments")
	}
	if err := sf.validate(); err != nil {
		return err
	}
	stateDirPath := resolveStateDir(*stateDir)
	// Both locks are held until the teardown ends, so that no `up` can start
	// meanwhile.
	var stop func(string, int) error
	if *force {
		stop = func(path string, pid int) error {
			_, _ = fmt.Fprintf(stderr, "meshvpn down: warning: forcing teardown: stopping the running meshvpn up (pid %d)\n", pid)
			return stopUp(path, pid)
		}
	}
	hostLk, err := takeHostLock(hostRoleDown, stop, hostLockWait)
	if err != nil {
		if errors.Is(err, errUpRunning) {
			return upRunningForDownError(stateDirPath)
		}
		return fmt.Errorf("%w (nothing was changed)", err)
	}
	defer hostLk.release()
	lock, err := acquireUpLock(stateDirPath)
	if err != nil {
		if errors.Is(err, errUpRunning) {
			if !*force {
				return upRunningForDownError(stateDirPath)
			}
			// We hold the host lock, so this `up` does not: it cannot be
			// identified, and it would undo the teardown.
			return fmt.Errorf("a meshvpn up that --force cannot stop holds %s and would re-install the kill switch; stop it (systemctl stop meshvpn / meshvpn service stop / SIGTERM), then run `meshvpn down` again (nothing was changed)", upLockPath(stateDirPath))
		}
		if !*force {
			return fmt.Errorf("%w (nothing was changed; pass --force to tear down without the lock)", err)
		}
		_, _ = fmt.Fprintf(stderr, "meshvpn down: warning: ignoring up lock check error due to --force: %v\n", err)
	}
	defer lock.release()
	ctx, cancel := context.WithTimeout(context.Background(), sysTimeout)
	defer cancel()
	downErr := downFn(ctx, sf)
	bootErr := cleanupBootState(stateDirPath)
	if err := errors.Join(downErr, bootErr); err != nil {
		return err
	}
	if terr := recordUserDown(*telemetryDir, os.Getenv("SERVICE_RESULT"), nil); terr != nil {
		_, _ = fmt.Fprintf(stderr, "meshvpn down: telemetry: %v\n", terr)
	}
	return nil
}

// upConfigOptions selects where `meshvpn up` loads its path configuration from.
type upConfigOptions struct {
	BundleFile    string
	PathsFile     string
	PathsExplicit bool
	StateDir      string
	NetworkID     string
	DeviceID      string
	Now           func() time.Time
}

// loadUpConfig resolves and verifies the path configuration for `meshvpn up`:
//   - --bundle FILE: verifies the signed NetworkBundle with core/bundle before
//     use (same verification and anti-rollback as `bundle update`), updates
//     the active bundle when newer, and compiles the effective ClientView.
//   - active enrolled bundle in StateDir (offline fallback) when neither
//     --bundle nor explicit --paths was given.
//   - --paths FILE (legacy v0 paths.json).
func loadUpConfig(opts upConfigOptions, log *slog.Logger) (*pathconf.File, error) {
	cfg, _, _, err := loadUpConfigMeta(opts, log)
	return cfg, err
}

func loadUpConfigMeta(opts upConfigOptions, log *slog.Logger) (*pathconf.File, uint64, time.Time, error) {
	if opts.BundleFile != "" && opts.PathsExplicit {
		return nil, 0, time.Time{}, errors.New("--bundle and --paths are mutually exclusive")
	}
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	if opts.BundleFile != "" {
		mgr := enroll.NewManager(opts.StateDir)
		mgr.Store.WithClock(nowFn)
		res, err := mgr.ImportFileWithPin(opts.BundleFile, opts.NetworkID, opts.DeviceID)
		if err != nil {
			return nil, 0, time.Time{}, err
		}
		now := nowFn().UTC()
		nowHLC := hlc.New(now.UnixMilli(), 0).Uint64()
		softAt := enroll.SoftExpiryAt(res.Verified)
		if log != nil {
			log.Info("bundle verified", "seq", res.Seq, "result", res.Result)
			if !softAt.IsZero() && now.After(softAt) {
				log.Warn(softExpiryWarning, "seq", res.Seq, "soft_expiry_at", softAt.Format(time.RFC3339))
			}
		}
		cfg, err := pathconf.FromBundle(res.Verified.View, res.Verified.Creds, nowHLC)
		return cfg, res.Seq, softAt, err
	}
	if !opts.PathsExplicit {
		st := enroll.NewStore(opts.StateDir).WithClock(nowFn)
		if st.HasActiveBundle() {
			active, err := st.LoadActiveVerified()
			if err != nil {
				return nil, 0, time.Time{}, err
			}
			softAt := active.SoftExpiryAt()
			if active.SoftExpired && log != nil {
				attrs := []any{"seq", active.Verified.Bundle.Seq}
				if !softAt.IsZero() {
					attrs = append(attrs, "soft_expiry_at", softAt.Format(time.RFC3339))
				}
				log.Warn(softExpiryWarning, attrs...)
			}
			cfg, err := pathconf.FromBundle(active.Verified.View, active.Verified.Creds, active.NowHLC)
			return cfg, active.Verified.Bundle.Seq, softAt, err
		}
		if st.HasState() {
			if _, err := st.LoadState(); err != nil {
				return nil, 0, time.Time{}, err
			}
		}
	}
	cfg, err := pathconf.Load(opts.PathsFile)
	return cfg, 0, time.Time{}, err
}

// lanSpec is the parsed --lan flag.
type lanSpec struct {
	// auto adds the private subnets of the host's interfaces.
	auto bool
	// extra are the CIDRs given explicitly.
	extra []netip.Prefix
}

// prefixes is the allow-list as of now.
func (l lanSpec) prefixes(tun string) []netip.Prefix {
	var out []netip.Prefix
	if l.auto {
		out = platform.LocalLAN(interfacePrefixes(tun))
	}
	return append(out, l.extra...)
}

// parseLAN parses the --lan flag: "off", or a comma list of CIDRs and
// "auto".
func parseLAN(v string) (lanSpec, error) {
	var out lanSpec
	if v == "off" || v == "" {
		return out, nil
	}
	for _, f := range strings.Split(v, ",") {
		f = strings.TrimSpace(f)
		if f == "auto" {
			out.auto = true
			continue
		}
		p, err := netip.ParsePrefix(f)
		if err != nil {
			return lanSpec{}, fmt.Errorf("--lan: %w", err)
		}
		out.extra = append(out.extra, p.Masked())
	}
	return out, nil
}

// interfacePrefixes lists the addresses of every interface except loopback
// and the TUN.
func interfacePrefixes(tun string) []netip.Prefix {
	ifs, err := net.Interfaces()
	if err != nil {
		return nil
	}
	var out []netip.Prefix
	for _, i := range ifs {
		if i.Flags&net.FlagLoopback != 0 || i.Name == tun {
			continue
		}
		addrs, err := i.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			if n, ok := a.(*net.IPNet); ok {
				if p, err := netip.ParsePrefix(n.String()); err == nil {
					out = append(out, p)
				}
			}
		}
	}
	return out
}

// notify sends a state change to systemd (sd_notify); a no-op outside a
// Type=notify unit.
func notify(log *slog.Logger, state string) {
	name := os.Getenv("NOTIFY_SOCKET")
	if name == "" {
		return
	}
	if name[0] == '@' {
		name = "\x00" + name[1:]
	}
	c, err := net.DialUnix("unixgram", nil, &net.UnixAddr{Name: name, Net: "unixgram"})
	if err != nil {
		log.Warn("sd_notify", "err", err.Error())
		return
	}
	defer func() { _ = c.Close() }()
	if _, err := c.Write([]byte(state)); err != nil {
		log.Warn("sd_notify", "err", err.Error())
	}
}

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
	"meshvpn.local/client/telemetry"
	"meshvpn.local/core/hlc"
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

// cmdUp is the system-wide mode (docs/CLIENT.md §12): kill switch → TUN →
// routing and DNS → path selection, in the foreground until SIGTERM.
//
// A clean stop (SIGINT/SIGTERM, or a local API disconnect) removes everything
// and opens the network.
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
	fromBundle := !pathsExplicit && (*bundleFile != "" || enroll.NewStore(stateDirPath).HasActiveBundle())
	startSeq := activeSeq(stateDirPath)
	cfg, cfgSeq, softExpiryAt, err := loadUpConfigMeta(upConfigOptions{
		BundleFile:    *bundleFile,
		PathsFile:     *pathsFile,
		PathsExplicit: pathsExplicit,
		StateDir:      stateDirPath,
		NetworkID:     *networkID,
		DeviceID:      *deviceID,
	}, log)
	if err != nil {
		err = preLockFail(err)
		newStatusWriter(stateDirPath, "tun", nil, startSeq, log).finish(err)
		return err
	}
	if cfgSeq > 0 {
		startSeq = cfgSeq
	}
	if !systemSupported() {
		return fmt.Errorf("up is not supported on %s yet", runtime.GOOS)
	}
	eps, err := cfg.Endpoints()
	if err != nil {
		return preLockFail(err)
	}
	lanCfg, err := parseLAN(*lan)
	if err != nil {
		return preLockFail(err)
	}
	// Geo-split lists are read here, before anything changes on the host:
	// a broken list fails the start instead of leaving a half-configured
	// session.
	s, err := sf.newSystem(eps, lanCfg, *inbound, log)
	if err != nil {
		return preLockFail(err)
	}
	geo := s.geo
	tunCfg := &engine.TUNConfig{
		Name:      s.tun,
		Address:   s.tunAddr,
		DNSServer: *dnsServer,
		IPv4Only:  s.ipv4Only,
		GeoSplit:  geo.engine(),
	}
	if err := engine.ValidateLocalRules(tunCfg, overrideRules); err != nil {
		return preLockFail(err)
	}
	sys := func() (context.Context, context.CancelFunc) {
		return context.WithTimeout(context.Background(), sysTimeout)
	}

	// Taken first and so released last: whoever gets it next finds this
	// process done with the kill switch.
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

	sw := newStatusWriter(stateDirPath, "tun", cfg, startSeq, log)
	if !softExpiryAt.IsZero() {
		sw.setBundleMeta(startSeq, softExpiryAt)
	}
	defer func() { sw.finish(retErr) }()

	ctx, cancel := sys()
	err = s.Lock(ctx)
	cancel()
	if err != nil {
		return preLockFail(err)
	}
	if s.saveBootKillSwitch != nil {
		if berr := s.saveBootKillSwitch(stateDirPath); berr != nil {
			log.Warn("boot kill switch file not saved", "err", berr.Error())
		}
	}
	log.Info("kill switch installed", append(s.lockAttrs, "geo_split", geo != nil)...)
	// Started only now so that nothing in the local API can delay the lock.
	ctl := newSessionController(sw.snapshot, enroll.NewStore(stateDirPath).HasActiveBundle, fromBundle)
	ctl.imports = newIPCEnrollment(stateDirPath)
	stopLocalAPI := startLocalAPI(sw, ctl, log)
	defer stopLocalAPI()
	// From here on: with `up` started before DHCP the LAN is still empty,
	// and SSH from it stays cut until the address is picked up.
	stopLAN := startLANWatcher(s.refreshLAN, lanPollInterval, sysTimeout, log)
	defer stopLAN()
	if overrideRules != nil {
		log.Info("local override rules loaded", "count", overrideRules.Len())
	}
	failClosed := func(err error) error {
		return fmt.Errorf("%w (the kill switch stays; `meshvpn down` opens the network)", err)
	}

	var telCfg *agent.TelemetryConfig
	if rec := openTelemetry(log, *kf.telemetryDir); rec != nil {
		defer func() { _ = rec.Close() }()
		telCfg = &agent.TelemetryConfig{
			Recorder:    rec,
			Mode:        "tun",
			IgnoreIface: s.tun,
		}
	}
	a := kf.agent(log, cfg, telCfg, sw)
	sw.setAgent(a)
	at := newAuthorityTunnel(stateDirPath, log)
	live := newLiveConfig(cfg)
	eng, err := engine.New(engine.Config{
		Control:        at.engineConfig(),
		Decider:        a.Decider(),
		Resolver:       live.resolver(s.mark),
		ProbeTarget:    cfg.Probe.Target,
		ProbeTargetFor: live.probeTargetFor,
		ProbeLightPath: cfg.Probe.LightPath,
		ProbeDeepPath:  cfg.Probe.DeepPath,
		DialTimeout:    kf.config().DialTimeout,
		SampleInterval: kf.config().SampleInterval,
		LogLevel:       *kf.logLevel,
		Rules:          overrideRules,
		TUN:            tunCfg,
	})
	if err != nil {
		return failClosed(err)
	}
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
	ctx, cancel = sys()
	err = s.Attach(ctx)
	cancel()
	if err != nil {
		a.Stop()
		_ = eng.Shutdown()
		return failClosed(err)
	}
	sw.refresh()
	at.publish(eng, log)
	applier := &bundleApplier{live: live, agent: a, status: sw, log: log}
	if s.allowEndpoints != nil {
		applier.allow = s.allowEndpoints
	} else {
		applier.fixed = eps
	}
	stopUpdates := startBundleUpdater(bundleUpdaterSetup{
		stateDir: stateDirPath, enabled: fromBundle, seq: startSeq,
		tunnel: at, applier: applier, log: log,
	})
	stopRecover := startNetRecoverer(netRecovererSetup{
		poll: s.pollGateway, recover: s.recover,
		timeout: sysTimeout, status: sw, log: log,
	})
	// Register signal handlers before notifying systemd READY=1 so a
	// reload/stop sent immediately after startup cannot hit the default
	// SIGHUP disposition and kill the daemon while the kill switch is armed.
	sigs := watchSignals()
	defer sigs.stop()
	sigs.apiStop = ctl.stop
	ctl.setReady()
	log.Info("up", "tun", s.tun, "address", s.tunAddr.String(), "dns", s.dnsMode(), "paths", len(cfg.Paths))
	notify(log, "READY=1\nSTATUS=up")

	var reload func()
	if geo != nil {
		reload = func() {
			if err := geo.reload(log); err != nil {
				sw.setError(geoReloadErrorPrefix + err.Error())
				log.Warn("geo-split reload failed; the previous lists stay", "err", err.Error())
				return
			}
			sw.clearErrorPrefix(geoReloadErrorPrefix)
		}
	}
	sig := waitForSignalSet(sigs, log, a, *kf.explainLog, sw, reload)
	ctl.setStopping()

	sw.setState(statusStopping)
	notify(log, "STOPPING=1")
	log.Info("stopping", "signal", signalDetail(sig))
	stopLocalAPI()
	stopRecover()
	stopLAN()
	stopUpdates()
	at.withdraw(log)
	a.StopWithReason(telemetry.DownSignal, signalDetail(sig))
	dumpSnapshot(log, a, *kf.explainLog)
	// Routing first: until the kill switch goes, nothing can leave
	// outside the tunnel while the engine shuts down. On system shutdown
	// or reboot, keep the kill switch armed (and the early-boot file in
	// place) so no traffic leaks before shutdown completes or on next boot.
	keepKillSwitch := shouldKeepKillSwitchOnStop(context.Background(), sig)
	var removeBoot func() error
	if s.removeBootKillSwitch != nil {
		removeBoot = func() error { return s.removeBootKillSwitch(stateDirPath) }
	}
	if err := teardownSession(sys, s, eng.Shutdown, removeBoot, keepKillSwitch, unlockDespiteCleanupError(sig), log); err != nil {
		return err
	}
	log.Info("down", "dropped_events", eng.Dropped(), "kill_switch_kept", keepKillSwitch)
	return nil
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

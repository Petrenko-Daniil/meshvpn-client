// meshvpn is the MeshVPN native client for Linux and Windows.
//
//	meshvpn keygen [--state-dir DIR] [--force] [--json]
//	meshvpn enroll (<invite> | - | --stdin) [--state-dir DIR] [--force] [--timeout 30s] [--json]
//	meshvpn bundle update [--state-dir DIR] [--timeout 30s] [--json]
//	meshvpn up [--bundle FILE | --paths /etc/meshvpn/paths.json] [--state-dir DIR] [--lan auto|off|CIDR,...] [--rules FILE] [--explain-log FILE]
//	meshvpn down [--state-dir DIR] [--force]
//	meshvpn status [--state-dir DIR] [--json]
//	meshvpn doctor [--state-dir DIR] [--rules FILE] [--timeout 5s] [--json]
//	meshvpn service install|uninstall|start|stop   (Windows)
//	meshvpn run [--bundle FILE | --paths paths.json] [--state-dir DIR] [--listen 127.0.0.1:1080] [--rules FILE] [--explain-log FILE]
//	meshvpn rules check FILE [--domain X | --ip Y] [--json]
//	meshvpn paths dump [--bundle FILE | --paths FILE] [--state-dir DIR] [--transport LIST]
//	meshvpn timeline [--since 1h] [--session ID] [--json]
//	meshvpn fixture-config <client.json> [--sni NAME]... [--server ADDR]... [--transports LIST] > paths.json
//	meshvpn explain [--json] FILE
//
// Reality and Hysteria2 hops need the build tags with_utls,with_quic.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"math"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"meshvpn.local/client/agent"
	"meshvpn.local/client/engine"
	"meshvpn.local/client/enroll"
	"meshvpn.local/client/pathconf"
	"meshvpn.local/client/telemetry"
	"meshvpn.local/core/path"
)

func main() {
	if ok, code := runAsService(os.Args[1:]); ok {
		os.Exit(code)
	}
	os.Exit(dispatchIO(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

// serviceStop delivers a service manager Stop to waitForSignal (Windows
// service mode); nil, and so never ready, otherwise.
var serviceStop chan os.Signal

// shutdownSignal is delivered on OS shutdown/reboot so `meshvpn up` stops
// without unlocking the kill switch (preserving persistent protection across
// reboot).
type shutdownSignal string

func (s shutdownSignal) String() string { return string(s) }
func (s shutdownSignal) Signal()        {}

const sigShutdown = shutdownSignal("SHUTDOWN")

func usage(w io.Writer) int {
	_, _ = fmt.Fprintf(w, `meshvpn client (%s/%s)

usage:
  meshvpn keygen [--state-dir DIR] [--force] [--json]
  meshvpn enroll (<invite> | - | --stdin) [--state-dir DIR] [--force] [--timeout 30s] [--json]
  meshvpn bundle update [--state-dir DIR] [--timeout 30s] [--json]
  meshvpn up [--bundle FILE | --paths FILE] [--state-dir DIR] [--lan auto|off|CIDR,...] [--dns HOST[:PORT]] [--rules FILE] [--explain-log FILE]
  meshvpn down [--state-dir DIR] [--force]
  meshvpn status [--state-dir DIR] [--json]
  meshvpn doctor [--state-dir DIR] [--rules FILE] [--timeout 5s] [--json]
  meshvpn service install [UP FLAGS] | uninstall | start | stop   (Windows)
  meshvpn run [--bundle FILE | --paths FILE] [--state-dir DIR] [--listen HOST:PORT] [--rules FILE] [--explain-log FILE] [--log-level LEVEL]
  meshvpn rules check FILE [--domain X | --ip Y] [--json]
  meshvpn paths dump [--bundle FILE | --paths FILE] [--state-dir DIR] [--transport LIST]
  meshvpn timeline [--since 1h] [--session ID] [--json] [--dir DIR]
  meshvpn fixture-config CLIENT_JSON [--sni NAME]... [--server ADDR]... [--transports LIST]
  meshvpn explain [--json] FILE
`, runtime.GOOS, runtime.GOARCH)
	return 2
}

func dispatch(args []string, stdout, stderr io.Writer) int {
	return dispatchIO(args, nil, stdout, stderr)
}

func dispatchIO(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		return usage(stderr)
	}
	var err error
	switch args[0] {
	case "keygen":
		err = cmdKeygen(args[1:], stdout, stderr)
	case "enroll":
		err = cmdEnrollIO(args[1:], stdin, stdout, stderr)
	case "bundle":
		err = cmdBundle(args[1:], stdout, stderr)
	case "run":
		err = cmdRun(args[1:], stderr)
	case "rules":
		err = cmdRules(args[1:], stdout, stderr)
	case "paths":
		err = cmdPaths(args[1:], stdout, stderr)
	case "up":
		err = cmdUp(args[1:], stderr)
	case "down":
		err = cmdDown(args[1:], stderr)
	case "status":
		err = cmdStatus(args[1:], stdout, stderr)
	case "doctor":
		err = cmdDoctor(args[1:], stdout, stderr)
	case "service":
		err = cmdService(args[1:], stderr)
	case "timeline":
		err = cmdTimeline(args[1:], stdout, stderr)
	case "fixture-config":
		err = cmdFixtureConfig(args[1:], stdout, stderr)
	case "explain":
		err = cmdExplain(args[1:], stdout, stderr)
	case "-h", "--help", "help":
		usage(stdout)
		return 0
	default:
		return usage(stderr)
	}
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "meshvpn %s: %v\n", args[0], err)
		return 1
	}
	return 0
}

type listFlag []string

func (l *listFlag) String() string     { return strings.Join(*l, ",") }
func (l *listFlag) Set(v string) error { *l = append(*l, v); return nil }

// parseInterleaved parses flags that may come before or after positionals.
func parseInterleaved(fs *flag.FlagSet, args []string) ([]string, error) {
	var pos []string
	for {
		if err := fs.Parse(args); err != nil {
			return nil, err
		}
		args = fs.Args()
		if len(args) == 0 {
			return pos, nil
		}
		pos = append(pos, args[0])
		args = args[1:]
	}
}

func cmdFixtureConfig(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("fixture-config", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var snis, servers listFlag
	fs.Var(&snis, "sni", "Reality server name, repeatable, in preference order (default: client.json)")
	fs.Var(&servers, "server", "address to dial, repeatable (default: client.json server)")
	transports := fs.String("transports", strings.Join(pathconf.DefaultFixtureTransports, ","),
		"comma list of reality-vision, xhttp-stream-up, xhttp-packet-up, hysteria2")
	pos, err := parseInterleaved(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return errors.New("need exactly one client.json")
	}
	c, err := pathconf.LoadFixtureClient(pos[0])
	if err != nil {
		return err
	}
	f, err := pathconf.FromFixture(c, pathconf.FixtureOptions{
		Servers: servers, SNIs: snis, Transports: strings.Split(*transports, ","),
	})
	if err != nil {
		return err
	}
	enc := json.NewEncoder(stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(f)
}

func cmdExplain(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("explain", flag.ContinueOnError)
	fs.SetOutput(stderr)
	asJSON := fs.Bool("json", false, "output structured JSON")
	pos, err := parseInterleaved(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return errors.New("need the explain log file")
	}
	b, err := os.ReadFile(pos[0]) //nolint:gosec // operator-supplied file
	if err != nil {
		return err
	}
	var s agent.Snapshot
	if err := json.Unmarshal(b, &s); err != nil {
		return err
	}
	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(s)
	}
	w := func(format string, a ...any) { _, _ = fmt.Fprintf(stdout, format, a...) }
	w("snapshot at %s\n\npaths:\n", s.At.Format(time.RFC3339))
	for _, p := range s.Paths {
		w("  %-24s %-10s verified=%-5v conns=%d rtt=%v cost=%v flaps=%d reason=%s %s\n",
			p.Path, p.State, p.Verified, p.Conns, p.RTT, p.Cost, p.Flaps, p.Reason, p.Detail)
	}
	w("\nswitches:\n")
	for _, sw := range s.Switches {
		w("  %s %s %s -> %s (%s)\n", sw.At.Format("15:04:05.000"), sw.Key, sw.From, sw.To, sw.Reason)
	}
	w("\nhistory:\n")
	for _, t := range s.History {
		w("  %s %s %s -> %s (%s) %s\n", t.At.Format("15:04:05.000"), t.Path, t.From, t.To, t.Reason, t.Detail)
	}
	w("\nprobes=%d deep=%d new_handshakes=%d deep_bytes=%d\n",
		s.Stats.Probes, s.Stats.DeepProbes, s.Stats.NewHandshakes, s.Stats.DeepBytes)
	return nil
}

// kernelFlags are the agent flags shared by run and up.
type kernelFlags struct {
	explainLog   *string
	telemetryDir *string
	logLevel     *string
	tick         *time.Duration
	rxGapMin     *uint64
	newTLS       *time.Duration
}

// addKernelFlags registers the kernel overrides. Every default comes from
// path.DefaultConfig(), the one configuration pathsim checks: the
// flags only override it for field experiments until tactics deliver values.
func addKernelFlags(fs *flag.FlagSet) *kernelFlags {
	d := path.DefaultConfig()
	return &kernelFlags{
		explainLog:   fs.String("explain-log", "", "write the kernel state (meshvpn explain) to this file"),
		telemetryDir: fs.String("telemetry-dir", "", "local flight-recorder ring directory (default: client state dir)"),
		logLevel:     fs.String("log-level", "warn", "log level (sing-box; debug enables kernel trace logs)"),
		tick:         fs.Duration("tick", d.TickInterval, "kernel tick interval"),
		rxGapMin:     fs.Uint64("rx-gap-min-bytes", d.RxGapMinBytes, "bytes a connection must receive before a silence counts as an rx gap"),
		newTLS:       fs.Duration("new-tls-interval", d.NewTLSInterval, "minimum gap between probes that open a new handshake to one entry"),
	}
}

// config returns path.DefaultConfig() with the flag overrides.
func (k *kernelFlags) config() path.Config {
	c := path.DefaultConfig()
	c.TickInterval = *k.tick
	c.RxGapMinBytes = *k.rxGapMin
	c.NewTLSInterval = *k.newTLS
	return c
}

func (k *kernelFlags) agent(log *slog.Logger, cfg *pathconf.File, tel *agent.TelemetryConfig, sw *statusWriter) *agent.Agent {
	return newAgent(log, cfg, k.config(), tel, sw)
}

func cmdRun(args []string, stderr io.Writer) (retErr error) {
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	fs.SetOutput(stderr)
	cf := addConfigFlags(fs)
	listen := fs.String("listen", "127.0.0.1:1080", "local mixed SOCKS5/HTTP inbound")
	rulesFile := addRulesFlag(fs)
	kf := addKernelFlags(fs)
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return errors.New("no positional arguments")
	}
	overrideRules, err := loadRulesFile(*rulesFile)
	if err != nil {
		return err
	}
	log := newLogger(stderr, *kf.logLevel)
	stateDir := resolveStateDir(*cf.stateDir)
	fromBundle := *cf.paths == "" && (*cf.bundle != "" || enroll.NewStore(stateDir).HasActiveBundle())
	startSeq := activeSeq(stateDir)
	cfg, cfgSeq, softExpiryAt, err := cf.loadMeta(log)
	if err != nil {
		newStatusWriter(stateDir, "proxy", nil, startSeq, log).finish(err)
		return err
	}
	if cfgSeq > 0 {
		startSeq = cfgSeq
	}
	sw := newStatusWriter(stateDir, "proxy", cfg, startSeq, log)
	if !softExpiryAt.IsZero() {
		sw.setBundleMeta(startSeq, softExpiryAt)
	}
	defer func() { sw.finish(retErr) }()
	var telCfg *agent.TelemetryConfig
	if rec := openTelemetry(log, *kf.telemetryDir); rec != nil {
		defer func() { _ = rec.Close() }()
		telCfg = &agent.TelemetryConfig{Recorder: rec, Mode: "proxy"}
	}
	a := kf.agent(log, cfg, telCfg, sw)
	sw.setAgent(a)
	at := newAuthorityTunnel(stateDir, log)
	live := newLiveConfig(cfg)
	eng, err := engine.New(engine.Config{
		Control:        at.engineConfig(),
		Listen:         *listen,
		Decider:        a.Decider(),
		Resolver:       live.resolver(0),
		ProbeTarget:    cfg.Probe.Target,
		ProbeTargetFor: live.probeTargetFor,
		ProbeLightPath: cfg.Probe.LightPath,
		ProbeDeepPath:  cfg.Probe.DeepPath,
		DialTimeout:    kf.config().DialTimeout,
		SampleInterval: kf.config().SampleInterval,
		LogLevel:       *kf.logLevel,
		Rules:          overrideRules,
	})
	if err != nil {
		return err
	}
	if overrideRules != nil {
		log.Info("local override rules loaded", "count", overrideRules.Len())
	}
	if err := eng.Start(); err != nil {
		_ = eng.Shutdown()
		return err
	}
	if err := a.Start(eng); err != nil {
		_ = eng.Shutdown()
		return err
	}
	sw.refresh()
	at.publish(eng, log)
	stopUpdates := startBundleUpdater(bundleUpdaterSetup{
		stateDir: stateDir, enabled: fromBundle, seq: startSeq, tunnel: at,
		applier: &bundleApplier{live: live, agent: a, status: sw, log: log}, log: log,
	})
	sigs := watchSignals()
	defer sigs.stop()
	log.Info("started", "listen", eng.ProxyAddr(), "paths", len(cfg.Paths))
	sig := waitForSignalSet(sigs, log, a, *kf.explainLog, sw, nil)
	sw.setState(statusStopping)
	log.Info("stopping", "signal", signalDetail(sig))
	stopUpdates()
	at.withdraw(log)
	a.StopWithReason(telemetry.DownSignal, signalDetail(sig))
	dumpSnapshot(log, a, *kf.explainLog)
	err = eng.Shutdown()
	log.Info("stopped", "dropped_events", eng.Dropped())
	return err
}

// signalSet holds pre-registered OS signal channels so callers can start
// catching SIGINT/SIGTERM/SIGHUP before advertising readiness.
type signalSet struct {
	stopCh chan os.Signal
	hupCh  chan os.Signal
	// apiStop delivers a local API disconnect; nil where there is none.
	apiStop chan os.Signal
}

func watchSignals() *signalSet {
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	// SIGHUP calls reload (the geo-split lists of `up`); with no reload it
	// is ignored instead of terminating the client.
	hupCh := make(chan os.Signal, 1)
	signal.Notify(hupCh, syscall.SIGHUP)
	return &signalSet{stopCh: sigCh, hupCh: hupCh}
}

func (s *signalSet) stop() {
	if s == nil {
		return
	}
	signal.Stop(s.stopCh)
	signal.Stop(s.hupCh)
}

// waitIdle blocks while the client is disconnected, until a `connect` asks
// for a new session (reconnect is true) or the OS asks the process to stop.
// SIGHUP is ignored: there is nothing to reload.
func waitIdle(sigs *signalSet, connect <-chan struct{}) (sig os.Signal, reconnect bool) {
	for {
		select {
		case sig := <-sigs.stopCh:
			return sig, false
		case sig := <-serviceStop:
			return sig, false
		case <-sigs.hupCh:
		case <-connect:
			// A stop that arrived together with the connect decides.
			select {
			case sig := <-sigs.stopCh:
				return sig, false
			case sig := <-serviceStop:
				return sig, false
			default:
				return nil, true
			}
		}
	}
}

// waitForSignalSet blocks until SIGINT, SIGTERM, serviceStop, or a local API
// disconnect, writing the explain log and refreshing runtime status every 5 s,
// and returns the received signal.
func waitForSignalSet(sigs *signalSet, log *slog.Logger, a *agent.Agent, explainLog string, sw *statusWriter, reload func()) os.Signal {
	t := time.NewTicker(5 * time.Second)
	defer t.Stop()
	for {
		select {
		case sig := <-sigs.stopCh:
			return sig
		case sig := <-serviceStop:
			return sig
		case sig := <-sigs.apiStop:
			// A stop from the OS that arrived together with the
			// disconnect decides: it may have to keep the kill switch.
			select {
			case other := <-sigs.stopCh:
				return other
			case other := <-serviceStop:
				return other
			default:
				return sig
			}
		case <-sigs.hupCh:
			if reload != nil {
				log.Info("reload", "signal", "SIGHUP")
				reload()
			}
		case <-t.C:
			dumpSnapshot(log, a, explainLog)
			sw.refresh()
		}
	}
}

func dumpSnapshot(log *slog.Logger, a *agent.Agent, explainLog string) {
	if explainLog == "" {
		return
	}
	if err := writeSnapshot(explainLog, a.Snapshot()); err != nil {
		log.Warn("explain-log", "err", err.Error())
	}
}

// newLogger builds the JSON slog logger: Info by default (keeps switch/probe/path
// logs at default --log-level warn) and Debug when --log-level is debug or trace.
func newLogger(w io.Writer, level string) *slog.Logger {
	lvl := slog.LevelInfo
	if strings.EqualFold(level, "debug") || strings.EqualFold(level, "trace") {
		lvl = slog.LevelDebug
	}
	return slog.New(slog.NewJSONHandler(w, &slog.HandlerOptions{Level: lvl}))
}

// formatTraceNum formats numeric trace inputs as a compact sorted "k=v ..." string.
func formatTraceNum(num map[string]float64) string {
	keys := make([]string, 0, len(num))
	for k := range num {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	var b strings.Builder
	for i, k := range keys {
		if i > 0 {
			b.WriteByte(' ')
		}
		b.WriteString(k)
		b.WriteByte('=')
		v := math.Round(num[k]*100) / 100
		b.WriteString(strconv.FormatFloat(v, 'f', -1, 64))
	}
	return b.String()
}

// newAgent builds the kernel loop with logging hooks and flight-recorder telemetry.
func newAgent(log *slog.Logger, cfg *pathconf.File, kcfg path.Config, tel *agent.TelemetryConfig, sw *statusWriter) *agent.Agent {
	return agent.New(agent.Config{
		Kernel:       &kcfg,
		TickInterval: kcfg.TickInterval,
		Telemetry:    tel,
		OnSwitch: func(s path.Switch) {
			log.Info("switch", "at", s.At, "key", s.Key, "from", s.From, "to", s.To, "reason", s.Reason)
			sw.refresh()
		},
		OnAction: func(act path.Action) {
			switch act.Kind {
			case path.ActProbe:
				kind := "light"
				if act.Probe.Kind == path.ProbeDeep {
					kind = "deep"
				}
				log.Info("probe", "path", act.Path, "kind", kind, "reason", act.Reason, "new_handshake", act.Probe.NewHandshake)
			case path.ActClosePath:
				log.Info("close-path", "path", act.Path, "reason", act.Reason)
			case path.ActCloseConn:
				log.Info("close-conn", "path", act.Path, "conn", act.Conn, "reason", act.Reason)
			}
		},
		OnTransition: func(t path.Transition) {
			log.Info("path", "at", t.At, "path", t.Path, "from", t.From.String(), "to", t.To.String(),
				"reason", t.Reason, "detail", t.Detail)
			sw.noteTransition(t)
			sw.refresh()
		},
		OnVerified: func(path.PathID) {
			sw.refresh()
		},
		OnTrace: func(recs []path.TraceRecord, dropped uint64) {
			if !log.Enabled(context.Background(), slog.LevelDebug) {
				return
			}
			if dropped > 0 {
				log.Debug("trace-dropped", "count", dropped)
			}
			for _, r := range recs {
				attrs := []any{"at", r.At, "kind", string(r.Kind), "path", string(r.Path)}
				if r.Reason != "" {
					attrs = append(attrs, "reason", string(r.Reason))
				}
				if r.Detail != "" {
					attrs = append(attrs, "detail", r.Detail)
				}
				if len(r.Num) > 0 {
					attrs = append(attrs, "num", formatTraceNum(r.Num))
				}
				log.Debug("trace", attrs...)
			}
		},
	}, cfg.Candidates())
}

// writeSnapshot replaces the file atomically.
func writeSnapshot(name string, s agent.Snapshot) error {
	b, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(name), ".explain-*")
	if err != nil {
		return err
	}
	if _, err := tmp.Write(b); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmp.Name())
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), name)
}

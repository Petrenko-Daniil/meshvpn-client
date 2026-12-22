// Package agent is the client's control loop: it glues the deterministic
// path kernel (core/path) to a dataplane (client/engine, contract C10).
//
// One mutex guards the kernel. The engine calls Route through the locked
// Decider adapter, one goroutine feeds engine events to Observe, and a
// ticker calls Tick and executes the returned actions on the dataplane.
// The wall clock and the crypto-seeded random source live here, not in core.
package agent

import (
	"context"
	crand "crypto/rand"
	"encoding/binary"
	"errors"
	"math/rand/v2"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"meshvpn.local/client/telemetry"
	"meshvpn.local/core/path"
)

// Kernel is the subset of *path.Engine the agent uses.
type Kernel interface {
	path.Decider
	SetPaths(cands []path.Candidate)
	Observe(ev path.Event)
	Tick() []path.Action
	Status() []path.Info
	History() []path.Transition
	Switches() []path.Switch
	Stats() path.Stats
	DrainTrace() ([]path.TraceRecord, uint64)
}

var _ Kernel = (*path.Engine)(nil)

// SystemClock is the wall clock in Unix milliseconds.
type SystemClock struct{}

// Now implements path.Clock.
func (SystemClock) Now() int64 { return time.Now().UnixMilli() }

// NewRand returns a ChaCha8 generator seeded from crypto/rand.
func NewRand() path.Rand {
	var seed [32]byte
	if _, err := crand.Read(seed[:]); err != nil {
		// crypto/rand does not fail on supported platforms; fall back to time.
		binary.LittleEndian.PutUint64(seed[:], uint64(time.Now().UnixNano())) //nolint:gosec // fallback only
	}
	return rand.New(rand.NewChaCha8(seed)) //nolint:gosec // jitter, not secrets
}

// Config configures an Agent.
type Config struct {
	// Kernel holds the kernel tunables; zero means path.DefaultConfig().
	Kernel *path.Config
	// Clock defaults to SystemClock, Rand to NewRand().
	Clock path.Clock
	Rand  path.Rand
	// TickInterval defaults to the kernel config's TickInterval
	// (path.DefaultConfig: one configuration for pathsim and the client).
	TickInterval time.Duration
	// OnSwitch and OnTransition, if set, are called (outside the kernel lock,
	// from the tick goroutine) for every new primary switch and path state
	// change, in order.
	OnSwitch     func(path.Switch)
	OnTransition func(path.Transition)
	// OnAction, if set, is called for every action before it is executed.
	OnAction func(path.Action)
	// Telemetry, if non-nil, records local flight-recorder telemetry each tick.
	Telemetry *TelemetryConfig
	// OnTrace, if set, is called (outside the kernel lock, from the tick
	// goroutine) with the decision trace drained on each tick.
	OnTrace func(recs []path.TraceRecord, dropped uint64)
	// OnProbe, if set, is called once per probe result (outside the kernel
	// lock, from the event goroutine, or from the tick goroutine when the
	// probe could not start), after the kernel has observed it. It must
	// not block. Nil (the default) costs nothing: no start times are kept.
	// It lets an embedding measurement service (issue #9) record the same
	// probes the client uses for path selection.
	OnProbe func(ProbeEvent)
	// OnVerified, if set, is called (outside the kernel lock, from the event
	// goroutine) when a path transitions from unverified to verified (via
	// ConnOpened or a successful probe). It must not block.
	OnVerified func(path.PathID)
}

// ProbeClass is the coarse outcome of one probe.
type ProbeClass uint8

// Probe outcomes.
const (
	// ProbeOK: the probe completed (deep probes: the full body arrived).
	ProbeOK ProbeClass = iota
	// ProbeFailed: the probe ran and failed (error, short body).
	ProbeFailed
	// ProbeTimeout: the probe ran and hit its deadline.
	ProbeTimeout
	// ProbeNoConn: path.CauseNoConn; nothing was sent and the kernel does
	// not count it against the path.
	ProbeNoConn
	// ProbeNotStarted: the dataplane refused to start the probe.
	ProbeNotStarted
)

func (c ProbeClass) String() string {
	switch c {
	case ProbeOK:
		return "ok"
	case ProbeFailed:
		return "failed"
	case ProbeTimeout:
		return "timeout"
	case ProbeNoConn:
		return "no_conn"
	case ProbeNotStarted:
		return "not_started"
	}
	return "unknown"
}

// probeStartCause prefixes the Cause of a probe the dataplane refused.
const probeStartCause = "probe-start: "

// ClassifyProbe returns the class of a probe result.
func ClassifyProbe(r path.ProbeResult) ProbeClass {
	switch {
	case r.OK:
		return ProbeOK
	case r.Cause == path.CauseNoConn:
		return ProbeNoConn
	case strings.HasPrefix(r.Cause, probeStartCause):
		return ProbeNotStarted
	case strings.Contains(r.Cause, "deadline exceeded") || strings.Contains(r.Cause, "timeout"):
		return ProbeTimeout
	}
	return ProbeFailed
}

// ProbeEvent is one probe result as reported to Config.OnProbe.
type ProbeEvent struct {
	Path  path.PathID
	Probe path.ProbeID
	Kind  path.ProbeKind
	Class ProbeClass
	// Duration is the agent-clock time from the probe action to its
	// result; zero if the start was not seen (e.g. a result after the
	// start record expired).
	Duration time.Duration
	// RTT is the dataplane's time to first byte; Bytes the body received.
	RTT   time.Duration
	Bytes uint32
	// Cause is the raw failure cause; empty when Class is ProbeOK.
	Cause string
}

// probeStartTTL bounds how long a probe start is remembered for
// ProbeEvent.Duration; a result that never comes must not leak.
const probeStartTTL = 10 * time.Minute

// TelemetryConfig wires a local flight recorder into the agent tick loop.
type TelemetryConfig struct {
	Recorder *telemetry.Recorder
	// Mode is recorded in session.up ("tun" or "proxy").
	Mode string
	// SnapshotInterval defaults to telemetry.DefaultSnapshotInterval (60 s).
	SnapshotInterval time.Duration
	// NetPollInterval defaults to telemetry.DefaultNetPollInterval (2 s).
	NetPollInterval time.Duration
	// IgnoreIface is the VPN TUN interface ignored when polling /proc/net/route.
	IgnoreIface string
	// NetMonitor overrides the default platform monitor (for tests).
	NetMonitor *telemetry.NetMonitor
	// DisableNetMonitor disables periodic route polling when true.
	DisableNetMonitor bool
}

// Snapshot is the kernel state for `meshvpn explain`.
type Snapshot struct {
	At       time.Time         `json:"at"`
	Paths    []path.Info       `json:"paths"`
	History  []path.Transition `json:"history"`
	Switches []path.Switch     `json:"switches"`
	Stats    path.Stats        `json:"stats"`
}

type liveDataplane interface {
	Dropped() uint64
	LiveConns() []path.ConnID
}

// Agent runs the loop. Create it with New, hand Decider() to the engine,
// then Start it with the engine as the dataplane.
type Agent struct {
	cfg   Config
	clock path.Clock

	mu              sync.Mutex
	k               Kernel
	specs           []path.PathSpec
	openConns       map[path.ConnID]path.PathID // mirrors kernel e.conns for overflow resync
	probeStarts     map[path.ProbeID]int64      // agent-clock ms of each probe action (only with OnProbe)
	lastSw          *path.Switch
	lastTr          *path.Transition
	started         bool
	stopped         bool
	ready           bool // the paths exist on the dataplane: Route may pick them
	lastTickDropped atomic.Uint64

	setMu  sync.Mutex // serializes SetPaths
	dp     path.Dataplane
	cancel context.CancelFunc
	wg     sync.WaitGroup

	// Flight-recorder state guarded by telMu.
	telMu        sync.Mutex
	tel          *telemetry.Recorder
	telMode      string
	telClock     telemetry.Clock
	sleepDet     *telemetry.SleepDetector
	netMon       *telemetry.NetMonitor
	snapInterval time.Duration
	netInterval  time.Duration
	lastSnapWall time.Time
	lastSnapMono time.Duration
	lastNetWall  time.Time
	lastNetMono  time.Duration
	downRecorded bool
}

// New creates an agent over the candidate paths.
func New(cfg Config, cands []path.Candidate) *Agent {
	if cfg.Clock == nil {
		cfg.Clock = SystemClock{}
	}
	if cfg.Rand == nil {
		cfg.Rand = NewRand()
	}
	kc := path.DefaultConfig()
	if cfg.Kernel != nil {
		kc = *cfg.Kernel
	}
	if cfg.TickInterval <= 0 {
		cfg.TickInterval = kc.TickInterval
	}
	k := path.New(kc, cfg.Clock, cfg.Rand)
	k.SetPaths(cands)
	specs := make([]path.PathSpec, len(cands))
	for i, c := range cands {
		specs[i] = c.Spec
	}
	a := &Agent{cfg: cfg, clock: cfg.Clock, k: k, specs: specs, openConns: map[path.ConnID]path.PathID{}, probeStarts: map[path.ProbeID]int64{}}
	if cfg.Telemetry != nil && cfg.Telemetry.Recorder != nil {
		tc := cfg.Telemetry
		a.tel = tc.Recorder
		a.telMode = tc.Mode
		a.telClock = tc.Recorder.Clock()
		a.sleepDet = telemetry.NewSleepDetector(cfg.TickInterval)
		a.snapInterval = tc.SnapshotInterval
		if a.snapInterval <= 0 {
			a.snapInterval = telemetry.DefaultSnapshotInterval
		}
		a.netInterval = tc.NetPollInterval
		if a.netInterval <= 0 {
			a.netInterval = telemetry.DefaultNetPollInterval
		}
		if !tc.DisableNetMonitor {
			if tc.NetMonitor != nil {
				a.netMon = tc.NetMonitor
			} else {
				a.netMon = telemetry.NewNetMonitor(tc.IgnoreIface)
			}
		}
	}
	return a
}

type lockedDecider struct{ a *Agent }

func (d lockedDecider) Route(m path.ConnMeta) path.Decision {
	d.a.mu.Lock()
	defer d.a.mu.Unlock()
	if !d.a.ready {
		// A connection that arrives before Start has put the paths on
		// the dataplane (e.g. DNS into a TUN that is already up) would
		// name a path the dataplane does not know, and its dial failure
		// would count against that path. Refuse it instead.
		return path.Decision{Reject: true, Reason: path.ReasonNoPath}
	}
	return d.a.k.Route(m)
}

// Decider returns a path.Decider safe for concurrent use: every Route
// takes the kernel lock. Until Start has materialised the paths, every
// connection is rejected with ReasonNoPath.
func (a *Agent) Decider() path.Decider { return lockedDecider{a} }

// Start materialises the paths on the dataplane and starts the event and
// tick goroutines. It must be called once.
func (a *Agent) Start(dp path.Dataplane) error {
	a.mu.Lock()
	if a.started {
		a.mu.Unlock()
		return errors.New("agent: already started")
	}
	a.started = true
	specs := a.specs
	a.mu.Unlock()
	ctx, cancel := context.WithCancel(context.Background())
	a.mu.Lock()
	if a.stopped {
		a.mu.Unlock()
		cancel()
		return nil
	}
	a.cancel = cancel
	a.mu.Unlock()
	if err := dp.EnsurePaths(ctx, specs); err != nil {
		cancel()
		return err
	}
	a.mu.Lock()
	if a.stopped {
		a.mu.Unlock()
		cancel()
		return nil
	}
	a.dp = dp
	a.ready = true
	var initInfos []path.Info
	if a.tel != nil {
		initInfos = a.k.Status()
	}
	a.wg.Add(2)
	a.mu.Unlock()
	if a.tel != nil {
		a.recordStart(specs, initInfos)
	}
	go a.eventLoop(ctx)
	go a.tickLoop(ctx)
	return nil
}

// Stop ends both goroutines and waits for them. It does not stop the
// dataplane. Safe to call more than once and before Start.
func (a *Agent) Stop() {
	a.StopWithReason(telemetry.DownSignal, "")
}

// StopWithReason ends both goroutines, drains any final kernel trace records,
// and writes a fsynced session.down event with the given reason and detail.
// Safe to call more than once and before Start.
func (a *Agent) StopWithReason(reason, detail string) {
	a.mu.Lock()
	a.stopped = true
	cancel := a.cancel
	a.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	a.wg.Wait()
	if a.tel != nil {
		a.mu.Lock()
		started := a.ready
		already := a.downRecorded
		var tailRecs []path.TraceRecord
		var tailDropped uint64
		if started && !already {
			a.downRecorded = true
			tailRecs, tailDropped = a.k.DrainTrace()
		}
		a.mu.Unlock()
		if started && !already {
			if tailDropped > 0 {
				_ = a.tel.RecordDropped(tailDropped, "kernel_trace")
			}
			for _, tr := range tailRecs {
				_ = a.tel.Record(telemetry.FromTraceRecord(tr))
			}
			if reason == "" {
				reason = telemetry.DownSignal
			}
			_ = a.tel.RecordSessionDown(reason, detail)
		}
	}
}

// Snapshot returns the kernel state.
func (a *Agent) Snapshot() Snapshot {
	a.mu.Lock()
	defer a.mu.Unlock()
	return Snapshot{
		At:       time.UnixMilli(a.clock.Now()).UTC(),
		Paths:    a.k.Status(),
		History:  a.k.History(),
		Switches: a.k.Switches(),
		Stats:    a.k.Stats(),
	}
}

// Primary returns the kernel's current primary path for key ("tcp" or "udp"),
// or empty when none is selected or the kernel does not expose Primary.
func (a *Agent) Primary(key string) path.PathID {
	a.mu.Lock()
	defer a.mu.Unlock()
	p, ok := a.k.(interface{ Primary(string) path.PathID })
	if !ok {
		return ""
	}
	return p.Primary(key)
}

func (a *Agent) pathVerifiedLocked(id path.PathID) bool {
	for _, info := range a.k.Status() {
		if info.Path == id {
			return info.Verified
		}
	}
	return false
}

func (a *Agent) observe(ev path.Event) {
	now := a.clock.Now()
	ev.At = time.UnixMilli(now).UTC()
	var probe *ProbeEvent
	var verified path.PathID
	a.mu.Lock()
	switch {
	case ev.ConnOpened != nil:
		a.openConns[ev.ConnOpened.Conn] = ev.ConnOpened.Path
	case ev.ConnClosed != nil:
		delete(a.openConns, ev.ConnClosed.Conn)
	case ev.ProbeResult != nil && a.cfg.OnProbe != nil:
		r := ev.ProbeResult
		probe = &ProbeEvent{
			Path: r.Path, Probe: r.Probe, Kind: r.Kind, Class: ClassifyProbe(*r),
			RTT: r.RTT, Bytes: r.Bytes, Cause: r.Cause,
		}
		if start, ok := a.probeStarts[r.Probe]; ok {
			delete(a.probeStarts, r.Probe)
			probe.Duration = time.Duration(max(now-start, 0)) * time.Millisecond
		}
	}
	var verifyPath path.PathID
	var wasVerified bool
	if a.cfg.OnVerified != nil {
		switch {
		case ev.ConnOpened != nil:
			verifyPath = ev.ConnOpened.Path
		case ev.ProbeResult != nil && ev.ProbeResult.OK:
			verifyPath = ev.ProbeResult.Path
		}
		if verifyPath != "" {
			wasVerified = a.pathVerifiedLocked(verifyPath)
		}
	}
	a.k.Observe(ev)
	if verifyPath != "" && !wasVerified && a.pathVerifiedLocked(verifyPath) {
		verified = verifyPath
	}
	a.mu.Unlock()
	if verified != "" {
		a.cfg.OnVerified(verified)
	}
	if probe != nil {
		a.cfg.OnProbe(*probe)
	}
}

// noteProbeStart remembers when a probe action ran (for ProbeEvent.Duration)
// and forgets starts older than probeStartTTL.
func (a *Agent) noteProbeStart(id path.ProbeID) {
	now := a.clock.Now()
	ttl := probeStartTTL.Milliseconds()
	a.mu.Lock()
	defer a.mu.Unlock()
	for pid, at := range a.probeStarts {
		if (now > at && now-at > ttl) || (at > now && at-now > ttl) {
			delete(a.probeStarts, pid)
		}
	}
	a.probeStarts[id] = now
}

// resyncConns reconciles openConns (and the kernel's connection table) against
// ldp.LiveConns when the dataplane event buffer has overflowed. Any open
// connection missing from LiveConns receives a synthetic ConnClosed so
// tracking state cannot leak if ConnClosed was dropped.
func (a *Agent) resyncConns(ldp liveDataplane) {
	a.mu.Lock()
	if len(a.openConns) == 0 {
		a.mu.Unlock()
		return
	}
	candidates := make(map[path.ConnID]path.PathID, len(a.openConns))
	for id, pid := range a.openConns {
		candidates[id] = pid
	}
	a.mu.Unlock()

	liveIDs := ldp.LiveConns()
	live := make(map[path.ConnID]struct{}, len(liveIDs))
	for _, id := range liveIDs {
		live[id] = struct{}{}
	}

	now := time.UnixMilli(a.clock.Now()).UTC()
	a.mu.Lock()
	for id, pid := range candidates {
		if _, ok := live[id]; ok {
			continue
		}
		if _, stillOpen := a.openConns[id]; !stillOpen {
			continue
		}
		delete(a.openConns, id)
		a.k.Observe(path.Event{
			At:         now,
			ConnClosed: &path.ConnClosed{Conn: id, Path: pid, Reason: path.ReasonClosed},
		})
	}
	a.mu.Unlock()
}

func (a *Agent) eventLoop(ctx context.Context) {
	defer a.wg.Done()
	events := a.dp.Events()
	ldp, hasLive := a.dp.(liveDataplane)
	var lastDropped uint64
	for {
		select {
		case <-ctx.Done():
			return
		case ev, ok := <-events:
			if !ok {
				return
			}
			a.observe(ev)
			if hasLive && len(events) == 0 {
				if d := ldp.Dropped(); d != lastDropped {
					a.resyncConns(ldp)
					lastDropped = d
				}
			}
		}
	}
}

func (a *Agent) tickLoop(ctx context.Context) {
	defer a.wg.Done()
	t := time.NewTicker(a.cfg.TickInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		a.tickOnce(ctx)
	}
}

// tickOnce runs one Tick and executes its actions.
func (a *Agent) tickOnce(ctx context.Context) {
	var (
		traceRecs    []path.TraceRecord
		traceDropped uint64
		snapInfos    []path.Info
		nowWall      time.Time
		nowMono      time.Duration
		needSnap     bool
	)
	if a.tel != nil {
		a.telMu.Lock()
		nowWall = a.telClock.Now()
		nowMono = a.telClock.Mono()
		needSnap = nowMono-a.lastSnapMono >= a.snapInterval || nowWall.Sub(a.lastSnapWall) >= a.snapInterval
		a.telMu.Unlock()
	}

	if ldp, ok := a.dp.(liveDataplane); ok {
		if d := ldp.Dropped(); d != a.lastTickDropped.Load() {
			a.resyncConns(ldp)
			a.lastTickDropped.Store(d)
		}
	}

	a.mu.Lock()
	acts := a.k.Tick()
	sws, trs := a.newRecords()
	traceRecs, traceDropped = a.k.DrainTrace()
	if a.tel != nil && needSnap {
		snapInfos = a.k.Status()
	}
	a.mu.Unlock()

	if a.cfg.OnTrace != nil && (len(traceRecs) > 0 || traceDropped > 0) {
		a.cfg.OnTrace(traceRecs, traceDropped)
	}
	if a.tel != nil {
		a.recordTick(nowWall, nowMono, traceRecs, traceDropped, snapInfos, needSnap)
	}
	for _, tr := range trs {
		if a.cfg.OnTransition != nil {
			a.cfg.OnTransition(tr)
		}
	}
	for _, sw := range sws {
		if a.cfg.OnSwitch != nil {
			a.cfg.OnSwitch(sw)
		}
	}
	for _, act := range acts {
		if ctx.Err() != nil {
			return
		}
		if a.cfg.OnAction != nil {
			a.cfg.OnAction(act)
		}
		a.execute(ctx, act)
	}
}

func (a *Agent) recordStart(specs []path.PathSpec, initInfos []path.Info) {
	a.telMu.Lock()
	defer a.telMu.Unlock()

	_, _, _ = a.tel.RecoverPreviousSession()
	ids := make([]string, len(specs))
	for i, s := range specs {
		ids[i] = string(s.ID)
	}
	_ = a.tel.RecordSessionUp(a.telMode, ids)

	nowWall := a.telClock.Now()
	nowMono := a.telClock.Mono()
	a.sleepDet.Check(nowWall, nowMono)

	if a.netMon != nil {
		if st, changed, err := a.netMon.Poll(); err == nil && changed {
			_ = a.tel.RecordNetChange(st)
		}
		a.lastNetWall = nowWall
		a.lastNetMono = nowMono
	}

	_ = a.tel.Record(telemetry.SnapshotRecord(initInfos))
	a.lastSnapWall = nowWall
	a.lastSnapMono = nowMono
}

func (a *Agent) recordTick(nowWall time.Time, nowMono time.Duration, traceRecs []path.TraceRecord, traceDropped uint64, snapInfos []path.Info, needSnap bool) {
	a.telMu.Lock()
	defer a.telMu.Unlock()

	if sleepEv, slept := a.sleepDet.Check(nowWall, nowMono); slept {
		_ = a.tel.RecordSleep(sleepEv)
	}
	if traceDropped > 0 {
		_ = a.tel.RecordDropped(traceDropped, "kernel_trace")
	}
	for _, tr := range traceRecs {
		_ = a.tel.Record(telemetry.FromTraceRecord(tr))
	}
	if needSnap {
		_ = a.tel.Record(telemetry.SnapshotRecord(snapInfos))
		a.lastSnapWall = nowWall
		a.lastSnapMono = nowMono
	}
	if a.netMon != nil && (nowMono-a.lastNetMono >= a.netInterval || nowWall.Sub(a.lastNetWall) >= a.netInterval) {
		if st, changed, err := a.netMon.Poll(); err == nil && changed {
			_ = a.tel.RecordNetChange(st)
		}
		a.lastNetWall = nowWall
		a.lastNetMono = nowMono
	}
}

func (a *Agent) execute(ctx context.Context, act path.Action) {
	switch act.Kind {
	case path.ActProbe:
		if a.cfg.OnProbe != nil {
			a.noteProbeStart(act.Probe.ID)
		}
		if _, err := a.dp.Probe(ctx, act.Path, act.Probe); err != nil {
			// The probe never started: report it as a failed result so
			// the kernel does not wait for the lost-probe guard.
			a.observe(path.Event{ProbeResult: &path.ProbeResult{
				Probe: act.Probe.ID, Path: act.Path, Kind: act.Probe.Kind, Cause: probeStartCause + err.Error(),
			}})
		}
	case path.ActClosePath:
		_ = a.dp.ClosePath(act.Path, act.Reason)
	case path.ActCloseConn:
		_ = a.dp.CloseConn(act.Conn, act.Reason)
	}
}

// newRecords returns switches and transitions recorded since the last call.
// Called with a.mu held.
func (a *Agent) newRecords() ([]path.Switch, []path.Transition) {
	sws := since(a.k.Switches(), a.lastSw)
	if len(sws) > 0 {
		last := sws[len(sws)-1]
		a.lastSw = &last
	}
	trs := since(a.k.History(), a.lastTr)
	if len(trs) > 0 {
		last := trs[len(trs)-1]
		a.lastTr = &last
	}
	return sws, trs
}

// since returns the elements after the last occurrence of seen (all of
// them when seen is nil or was dropped from the bounded history).
func since[T comparable](all []T, seen *T) []T {
	if seen == nil {
		return all
	}
	for i := len(all) - 1; i >= 0; i-- {
		if all[i] == *seen {
			return all[i+1:]
		}
	}
	return all
}

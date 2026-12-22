package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/common/dialer"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"
	"golang.org/x/net/publicsuffix"

	"meshvpn.local/core/path"
)

// meshOptions is the (empty) JSON options of the mesh outbound: paths come
// from EnsurePaths, decisions from the injected Decider.
type meshOptions struct{}

// registerMesh adds the mesh type to a registry; created receives the
// instance built by box.New.
func registerMesh(registry *outbound.Registry, e *Engine, created func(*meshOutbound)) {
	outbound.Register[meshOptions](registry, meshTag, func(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag string, _ meshOptions) (adapter.Outbound, error) {
		m, err := newMesh(ctx, router, logger, tag, e)
		if err == nil {
			created(m)
		}
		return m, err
	})
}

// meshOutbound is the `mesh` outbound: it owns the hops of every path, asks
// the Decider for every new connection, dials hedged, and tracks every
// connection and outer socket.
type meshOutbound struct {
	outbound.Adapter
	ctx        context.Context
	router     adapter.Router
	logger     log.ContextLogger
	registry   adapter.OutboundRegistry
	epRegistry adapter.EndpointRegistry
	e          *Engine

	decMu sync.Mutex // serialises Decider.Route

	setMu sync.Mutex // serialises ensurePaths and lifecycle stages

	mu      sync.Mutex
	paths   map[path.PathID]*meshPath
	conns   map[path.ConnID]*trackedConn
	stage   adapter.StartStage
	started bool
	closed  bool
}

// meshPath is one path and everything mesh owns for it.
type meshPath struct {
	id          path.PathID
	hops        []adapter.Outbound // hops[0] dials through root
	root        *socketDialer
	scope       *adapter.Scope // lifecycle of the hops, closed on removal
	initialized atomic.Bool    // set once hops ran Initialize (they then close via scope)
	mu          sync.Mutex
	sockets     map[path.SocketID]*socketConn
	conns       map[path.ConnID]*trackedConn
	removed     bool // guarded by mu; set when EnsurePaths dropped the path
	warm        bool // the spec asks for a warm connection to the entry
	// probeConn is the pooled probe connection (probe.go); guarded by mu.
	probeConn *probeConn
}

func (p *meshPath) last() adapter.Outbound { return p.hops[len(p.hops)-1] }

func newMesh(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag string, e *Engine) (*meshOutbound, error) {
	m := &meshOutbound{
		Adapter:    outbound.NewAdapter(meshTag, tag, []string{N.NetworkTCP, N.NetworkUDP}, nil),
		ctx:        ctx,
		router:     router,
		logger:     logger,
		registry:   service.FromContext[adapter.OutboundRegistry](ctx),
		epRegistry: service.FromContext[adapter.EndpointRegistry](ctx),
		e:          e,
		paths:      map[path.PathID]*meshPath{},
		conns:      map[path.ConnID]*trackedConn{},
	}
	if m.registry == nil {
		return nil, E.New("mesh: missing outbound registry in context")
	}
	// Hops are NOT built here: Registry.CreateOutbound holds the registry
	// mutex while it runs this constructor, so a nested CreateOutbound
	// deadlocks (S10). They are built by ensurePaths after box.New.
	return m, nil
}

// hopManager is the OutboundManager seen by hops: it resolves the detour
// tags of mesh-owned hops and falls back to the box's manager. This is how
// mesh injects its own root dialer into stock outbounds without patching
// common/dialer.
type hopManager struct {
	adapter.OutboundManager
	mu   sync.RWMutex
	hops map[string]adapter.Outbound
}

func (m *hopManager) Outbound(tag string) (adapter.Outbound, bool) {
	m.mu.RLock()
	o, ok := m.hops[tag]
	m.mu.RUnlock()
	if ok {
		return o, true
	}
	return m.OutboundManager.Outbound(tag)
}

func (m *hopManager) put(o adapter.Outbound) {
	m.mu.Lock()
	m.hops[o.Tag()] = o
	m.mu.Unlock()
}

// parseHop decodes one hop. Types known to the endpoint registry (WireGuard /
// AmneziaWG) become endpoint hops: an endpoint is also an adapter.Outbound,
// so the rest of the path machinery treats it like any outbound hop. Only
// userspace endpoints (gVisor netstack) are allowed: a hop must never touch
// host networking.
func (m *meshOutbound) parseHop(raw json.RawMessage) (typ string, opts any, isEndpoint bool, err error) {
	var head struct {
		Type string `json:"type"`
	}
	if err = json.Unmarshal(raw, &head); err != nil {
		return "", nil, false, err
	}
	if m.epRegistry != nil && head.Type != "" {
		if _, ok := m.epRegistry.CreateOptions(head.Type); ok {
			ep, err := parseEndpoint(m.ctx, raw)
			if err != nil {
				return "", nil, false, err
			}
			if wg, ok := ep.Options.(*option.WireGuardEndpointOptions); ok && wg.System {
				return "", nil, false, errors.New("wireguard hop requires userspace (system=false)")
			}
			return ep.Type, ep.Options, true, nil
		}
	}
	ob, err := parseOutbound(m.ctx, raw)
	if err != nil {
		return "", nil, false, err
	}
	return ob.Type, ob.Options, false, nil
}

func closeHops(hops []adapter.Outbound) {
	for _, h := range hops {
		if c, ok := h.(io.Closer); ok {
			_ = c.Close()
		}
	}
}

// buildPath resolves and constructs the hops of one path.
func (m *meshOutbound) buildPath(spec path.PathSpec) (*meshPath, error) {
	raws, err := m.e.cfg.Resolver(spec)
	if err != nil {
		return nil, fmt.Errorf("mesh: resolve path %q: %w", spec.ID, err)
	}
	if spec.ID == "" || len(raws) == 0 {
		return nil, fmt.Errorf("mesh: path %q needs an id and hops", spec.ID)
	}
	p := &meshPath{
		id:      spec.ID,
		sockets: map[path.SocketID]*socketConn{},
		conns:   map[path.ConnID]*trackedConn{},
		warm:    spec.Warm,
	}
	hm := &hopManager{
		OutboundManager: service.FromContext[adapter.OutboundManager](m.ctx),
		hops:            map[string]adapter.Outbound{},
	}
	hopCtx := service.ContextWith[adapter.OutboundManager](m.ctx, hm)
	prevTag := ""
	for i, raw := range raws {
		hopType, hopOpts, isEndpoint, err := m.parseHop(raw)
		if err != nil {
			closeHops(p.hops)
			return nil, fmt.Errorf("mesh: path %q hop %d: %w", spec.ID, i, err)
		}
		wrapper, ok := hopOpts.(option.DialerOptionsWrapper)
		if !ok {
			closeHops(p.hops)
			return nil, fmt.Errorf("mesh: path %q hop %d: type %s has no dialer options", spec.ID, i, hopType)
		}
		dopts := wrapper.TakeDialerOptions()
		if i == 0 {
			// The root socket keeps the first hop's own dial options
			// (bind interface, routing mark...), which stock sing-box
			// would ignore under a detour. When a Protect callback is
			// active, forbid options that disable auto_detect_interface
			// or conflict with caller-managed socket protection.
			if m.e.cfg.Protect != nil && (dopts.BindInterface != "" || dopts.Inet4BindAddress != nil || dopts.Inet6BindAddress != nil || dopts.RoutingMark != 0 || dopts.NetNs != "") {
				closeHops(p.hops)
				return nil, fmt.Errorf("mesh: path %q first hop cannot override bind interface, bind address, routing mark, or netns when Protect is set", spec.ID)
			}
			if isEndpoint && hopType == "wireguard" && dopts.UDPFragment == nil {
				dopts.UDPFragmentDefault = true
			}
			base, err := dialer.New(m.ctx, dopts, true)
			if err != nil {
				closeHops(p.hops)
				return nil, fmt.Errorf("mesh: root dialer of path %q: %w", spec.ID, err)
			}
			p.root = &socketDialer{tag: fmt.Sprintf("%s/%s/socket", m.Tag(), spec.ID), path: p, base: base, e: m.e}
			hm.put(p.root)
			prevTag = p.root.Tag()
		}
		dopts.Detour = prevTag
		wrapper.ReplaceDialerOptions(dopts)
		tag := fmt.Sprintf("%s/%s/%d-%s", m.Tag(), spec.ID, i, hopType)
		var child adapter.Outbound
		if isEndpoint {
			child, err = m.epRegistry.Create(hopCtx, m.router, m.logger, tag, hopType, hopOpts)
		} else {
			child, err = m.registry.CreateOutbound(hopCtx, m.router, m.logger, tag, hopType, hopOpts)
		}
		if err != nil {
			closeHops(p.hops)
			return nil, fmt.Errorf("mesh: create hop %s: %w", tag, err)
		}
		hm.put(child)
		p.hops = append(p.hops, child)
		prevTag = tag
	}
	p.scope = adapter.NewScope(m.ctx, m.logger)
	return p, nil
}

// startPathStages runs lifecycle stages on a path's hops.
func startPathStages(p *meshPath, stages ...adapter.StartStage) error {
	for _, stage := range stages {
		if stage == adapter.StartStateInitialize {
			p.initialized.Store(true)
		}
		for _, h := range p.hops {
			lc, ok := h.(adapter.Lifecycle)
			if !ok {
				continue
			}
			if err := p.scope.Start("mesh-hop/"+h.Tag(), lc, stage); err != nil {
				return err
			}
		}
	}
	return nil
}

// closePathScope closes a path's hops. Hops register their Close on the
// scope at Initialize; hops built but never initialized (for example an
// endpoint hop whose path was dropped before the box started) are closed
// directly so their device and netstack are released.
func closePathScope(p *meshPath) error {
	err := p.scope.Close()
	if !p.initialized.Load() {
		closeHops(p.hops)
	}
	return err
}

// ensurePaths replaces the path set. Kept IDs keep their hops and
// connections; removed paths are closed with their connections; new paths
// get every lifecycle stage the box has already run.
func (m *meshOutbound) ensurePaths(specs []path.PathSpec) error {
	m.setMu.Lock()
	defer m.setMu.Unlock()
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return errors.New("mesh: closed")
	}
	stage, started := m.stage, m.started
	existing := m.paths
	m.mu.Unlock()
	next := map[path.PathID]*meshPath{}
	var fresh []*meshPath
	fail := func(err error) error {
		for _, p := range fresh {
			_ = closePathScope(p)
		}
		return err
	}
	for _, spec := range specs {
		if _, dup := next[spec.ID]; dup {
			return fail(fmt.Errorf("mesh: duplicate path %q", spec.ID))
		}
		if old, ok := existing[spec.ID]; ok {
			next[spec.ID] = old
			continue
		}
		p, err := m.buildPath(spec)
		if err != nil {
			return fail(err)
		}
		fresh = append(fresh, p)
		if started {
			var stages []adapter.StartStage
			for _, s := range adapter.ListStartStages {
				if s <= stage {
					stages = append(stages, s)
				}
			}
			if err := startPathStages(p, stages...); err != nil {
				return fail(err)
			}
		}
		next[spec.ID] = p
	}
	m.mu.Lock()
	var removed []*meshPath
	for id, p := range m.paths {
		if _, ok := next[id]; !ok {
			removed = append(removed, p)
		}
	}
	m.paths = next
	m.mu.Unlock()
	for _, p := range removed {
		p.mu.Lock()
		p.removed = true
		p.mu.Unlock()
		m.closePathConns(p, path.ReasonPathsChanged)
		_ = closePathScope(p)
	}
	return nil
}

func (m *meshOutbound) hasPath(id path.PathID) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.paths[id] != nil
}

func (m *meshOutbound) getPath(id path.PathID) *meshPath {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.paths[id]
}

func (m *meshOutbound) allPaths() []*meshPath {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]*meshPath, 0, len(m.paths))
	for _, p := range m.paths {
		out = append(out, p)
	}
	return out
}

// Start implements adapter.Lifecycle: mesh runs the same stage on its hops.
func (m *meshOutbound) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	m.setMu.Lock()
	defer m.setMu.Unlock()
	for _, p := range m.allPaths() {
		if err := startPathStages(p, stage); err != nil {
			return err
		}
	}
	m.mu.Lock()
	m.stage, m.started = stage, true
	m.mu.Unlock()
	if stage == adapter.StartStateInitialize {
		scope.Add(m.closeAll)
	}
	return nil
}

func (m *meshOutbound) closeAll() error {
	m.setMu.Lock()
	defer m.setMu.Unlock()
	m.mu.Lock()
	m.closed = true
	paths := make([]*meshPath, 0, len(m.paths))
	for _, p := range m.paths {
		paths = append(paths, p)
	}
	m.paths = map[path.PathID]*meshPath{}
	m.mu.Unlock()
	var errs []error
	for _, p := range paths {
		p.mu.Lock()
		p.removed = true
		p.mu.Unlock()
		m.closePathConns(p, "shutdown")
		errs = append(errs, closePathScope(p))
	}
	return errors.Join(errs...)
}

// DialContext opens one application connection on the path the Decider
// chose. If Decision.Backup is set, it is dialed after HedgeDelay when the
// first dial has not completed, or at once when the first dial fails; the
// first success wins.
func (m *meshOutbound) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	id := path.ConnID(m.e.ids.Add(1))
	d := m.route(path.ConnMeta{Conn: id, Network: path.NetTCP, Destination: destOf(destination), Class: path.ClassInteractive})
	if d.Reject || d.Path == "" {
		return nil, E.New("mesh: no path: ", string(d.Reason))
	}
	backup := d.Backup
	if backup == d.Path {
		backup = ""
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	results := make(chan dialResult, 2)
	go func() { results <- m.dialRaw(ctx, id, d.Path, network, destination) }()
	pending, secondStarted := 1, false
	startSecond := func() {
		if secondStarted || backup == "" {
			return
		}
		secondStarted = true
		pending++
		go func() { results <- m.dialRaw(ctx, id, backup, network, destination) }()
	}
	var timerC <-chan time.Time
	if backup != "" {
		timer := time.NewTimer(d.HedgeDelay)
		defer timer.Stop()
		timerC = timer.C
	}
	var firstErr error
	for pending > 0 {
		select {
		case <-timerC:
			startSecond()
		case r := <-results:
			pending--
			if r.err != nil {
				if firstErr == nil {
					firstErr = r.err
				}
				if r.path == d.Path {
					startSecond()
				}
				continue
			}
			cancel() // abort the loser; a late success is closed below
			if pending > 0 {
				go func() {
					if l := <-results; l.err == nil {
						l.closeRaw()
					}
				}()
			}
			return m.track(id, r, r.path == backup), nil
		}
	}
	return nil, firstErr
}

func (m *meshOutbound) route(meta path.ConnMeta) path.Decision {
	m.decMu.Lock()
	defer m.decMu.Unlock()
	return m.e.cfg.Decider.Route(meta)
}

// destOf reduces a destination to eTLD+1 or the IP literal (privacy rule of
// ConnMeta).
func destOf(d M.Socksaddr) string {
	if d.Fqdn != "" {
		if s, err := publicsuffix.EffectiveTLDPlusOne(d.Fqdn); err == nil {
			return s
		}
		return d.Fqdn
	}
	return d.Addr.String()
}

type dialResult struct {
	path    path.PathID
	p       *meshPath
	conn    net.Conn
	rec     *dialRecord
	err     error
	elapsed time.Duration
}

func (r dialResult) closeRaw() {
	_ = r.conn.Close()
	r.rec.closeAll()
}

// dialRaw opens a connection over one path; it is not tracked yet. Failures
// not caused by cancellation are reported as DialFailed.
func (m *meshOutbound) dialRaw(ctx context.Context, conn path.ConnID, id path.PathID, network string, destination M.Socksaddr) dialResult {
	p := m.getPath(id)
	if p == nil {
		m.e.emit(path.Event{DialFailed: &path.DialFailed{Conn: conn, Path: id, Cause: "other"}})
		return dialResult{path: id, err: E.New("mesh: unknown path ", string(id))}
	}
	rec := &dialRecord{}
	dctx, cancel := context.WithTimeout(withDialRecord(ctx, rec), m.e.cfg.DialTimeout)
	defer cancel()
	started := time.Now()
	c, err := dialWithDeadline(dctx, p.last(), network, destination)
	elapsed := time.Since(started)
	if err != nil {
		rec.closeAll()
		if ctx.Err() == nil {
			m.e.emit(path.Event{DialFailed: &path.DialFailed{Conn: conn, Path: id, Elapsed: elapsed, Cause: dialCause(dctx, err, rec)}})
		}
		return dialResult{path: id, err: err}
	}
	return dialResult{path: id, p: p, conn: c, rec: rec, elapsed: elapsed}
}

// dialCause classifies a dial error: rst | handshake | timeout | other.
func dialCause(dctx context.Context, err error, rec *dialRecord) string {
	var ne net.Error
	switch {
	case errors.Is(err, syscall.ECONNRESET), errors.Is(err, syscall.ECONNREFUSED):
		return "rst"
	case dctx.Err() != nil, errors.Is(err, context.DeadlineExceeded), errors.As(err, &ne) && ne.Timeout():
		return "timeout"
	case rec.opened():
		return "handshake"
	default:
		return "other"
	}
}

func (m *meshOutbound) track(id path.ConnID, r dialResult, hedged bool) net.Conn {
	tc := &trackedConn{Conn: r.conn, id: id, path: r.p, rec: r.rec, owner: m}
	tc.emitMu.Lock()
	m.mu.Lock()
	m.conns[id] = tc
	m.mu.Unlock()
	r.p.mu.Lock()
	r.p.conns[id] = tc
	removed := r.p.removed
	r.p.mu.Unlock()
	m.e.emit(path.Event{ConnOpened: &path.ConnOpened{Conn: id, Path: r.path, DialTime: r.elapsed, Hedged: hedged}})
	tc.emitMu.Unlock()
	if removed {
		// EnsurePaths dropped the path while this dial was in flight.
		_ = tc.closeWith(path.ReasonPathsChanged)
	}
	return tc
}

func (m *meshOutbound) connClosed(tc *trackedConn, reason path.ReasonCode) {
	tc.path.mu.Lock()
	delete(tc.path.conns, tc.id)
	tc.path.mu.Unlock()
	m.mu.Lock()
	delete(m.conns, tc.id)
	m.mu.Unlock()
	tc.emitMu.Lock()
	m.e.emit(path.Event{ConnClosed: &path.ConnClosed{Conn: tc.id, Path: tc.path.id, Reason: reason}})
	tc.emitMu.Unlock()
}

func (m *meshOutbound) liveConns() []path.ConnID {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]path.ConnID, 0, len(m.conns))
	for id := range m.conns {
		out = append(out, id)
	}
	return out
}

// dialWithDeadline enforces the context deadline even if a hop's handshake
// ignores the context.
func dialWithDeadline(ctx context.Context, d N.Dialer, network string, destination M.Socksaddr) (net.Conn, error) {
	type result struct {
		c   net.Conn
		err error
	}
	ch := make(chan result, 1)
	go func() {
		c, err := d.DialContext(ctx, network, destination)
		ch <- result{c, err}
	}()
	select {
	case r := <-ch:
		return r.c, r.err
	case <-ctx.Done():
		go func() {
			if r := <-ch; r.c != nil {
				_ = r.c.Close()
			}
		}()
		return nil, E.Cause(ctx.Err(), "dial")
	}
}

// ListenPacket sends UDP over the decided path, without per-flow tracking
// yet.
func (m *meshOutbound) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	id := path.ConnID(m.e.ids.Add(1))
	d := m.route(path.ConnMeta{Conn: id, Network: path.NetUDP, Destination: destOf(destination), Class: path.ClassRealtime})
	if d.Reject || d.Path == "" {
		return nil, E.New("mesh: no path: ", string(d.Reason))
	}
	p := m.getPath(d.Path)
	if p == nil {
		return nil, E.New("mesh: unknown path ", string(d.Path))
	}
	return p.last().ListenPacket(ctx, destination)
}

// closeConn closes one tracked connection.
func (m *meshOutbound) closeConn(id path.ConnID, reason path.ReasonCode) {
	m.mu.Lock()
	tc := m.conns[id]
	m.mu.Unlock()
	if tc != nil {
		_ = tc.closeWith(reason)
	}
}

func (m *meshOutbound) closePath(id path.PathID, reason path.ReasonCode) {
	if p := m.getPath(id); p != nil {
		m.closePathConns(p, reason)
	}
}

// closePathConns closes every connection, the pooled probe connection and
// every outer socket of a path.
// Closing the app-side wrapper makes the engine's copy loop fail and close
// the inbound side, so the application sees the connection end (S10:
// ~0.1 ms).
func (m *meshOutbound) closePathConns(p *meshPath, reason path.ReasonCode) {
	p.mu.Lock()
	conns := make([]*trackedConn, 0, len(p.conns))
	for _, c := range p.conns {
		conns = append(conns, c)
	}
	socks := make([]*socketConn, 0, len(p.sockets))
	for _, s := range p.sockets {
		socks = append(socks, s)
	}
	p.mu.Unlock()
	p.dropProbeConn()
	for _, c := range conns {
		_ = c.closeWith(reason)
	}
	for _, s := range socks {
		_ = s.Close()
	}
}

// monitor emits ConnSample and SocketInfo events every interval.
func (m *meshOutbound) monitor(ctx context.Context, every time.Duration) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		m.sample()
	}
}

func (m *meshOutbound) sample() {
	var evs []path.Event
	for _, p := range m.allPaths() {
		p.expireProbeConn(m.e.cfg.ProbeConnIdle)
		p.mu.Lock()
		for _, c := range p.conns {
			s := c.sample()
			evs = append(evs, path.Event{ConnSample: &s})
		}
		for _, s := range p.sockets {
			if s.probe.Load() {
				continue
			}
			if info, ok := readTCPInfo(s.raw); ok {
				evs = append(evs, path.Event{SocketInfo: &path.SocketSample{
					Socket: s.id, Path: p.id, Unacked: info.Unacked,
					LastAckAgo: info.LastAckAgo, RTT: info.RTT, Retrans: info.TotalRetr,
				}})
			}
		}
		p.mu.Unlock()
	}
	for _, ev := range evs {
		m.e.emit(ev)
	}
}

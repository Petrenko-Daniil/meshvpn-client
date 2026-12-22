// Package engine is "meshbox" (ADR-0023): the sing-box engine embedded as a
// library in the client process, with our own `mesh` outbound that asks a
// path.Decider for every new connection and implements contract C10
// (path.Dataplane, core/path/contract.go).
//
// The public surface is core/path types plus Config. Everything specific to
// the sing-box code base lives behind box.go (building and starting the box,
// registries, option parsing) and the mesh outbound files, so switching the
// base from upstream sing-box to the sing-box-lx fork touches go.mod and
// those files only.
//
// The prototype this package is ported from is lab/spikes/s10-mesh-outbound.
package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"meshvpn.local/client/rules"
	"meshvpn.local/core/path"
)

// HopResolver turns a path into one sing-box outbound JSON object per hop,
// in dial order (element 0 is dialed from this device). Detour fields are
// overwritten by the engine. It is injected so that the transport catalogue
// (ClientView → outbound options) stays outside the engine and tests can
// supply their own hops.
type HopResolver func(spec path.PathSpec) ([]json.RawMessage, error)

// Config configures an Engine.
type Config struct {
	// Listen is the local mixed (SOCKS5/HTTP) inbound, host:port. Port 0
	// picks a free port; see Engine.ProxyAddr. Default 127.0.0.1:0, or no
	// mixed inbound at all when TUN is set.
	Listen string
	// TUN, if set, adds a TUN inbound (the system-wide mode of `meshvpn
	// up`). Routing, the kill switch and the system resolver are owned by
	// the caller (client/platform/linux), not by the engine.
	TUN *TUNConfig
	// Decider chooses a path for every new connection. Required.
	Decider path.Decider
	// Resolver builds hop outbounds for a path. Required.
	Resolver HopResolver
	// ProbeTarget is host:port of the HTTP endpoint reached through a path
	// by Probe (in production: the exit's overlay /generate_204 service).
	ProbeTarget string
	// ProbeTargetFor, if set, returns the probe target of one path; an
	// empty result falls back to ProbeTarget. A two-hop path probes its own
	// exit's overlay probe sink (end-to-end probe, ADR-0022 §3), so paths
	// to different exits have different targets.
	ProbeTargetFor func(path.PathID) string
	// ProbeLightPath is the light probe request path. Default /generate_204.
	ProbeLightPath string
	// ProbeDeepPath is a fmt pattern with one %d for the byte count.
	// Default /bytes?n=%d.
	ProbeDeepPath string
	// DialTimeout bounds one dial over one path. Default
	// path.DefaultConfig().DialTimeout (the value pathsim assumes).
	DialTimeout time.Duration
	// ProbeConnIdle: a pooled probe connection idle for longer is closed.
	// Default path.DefaultConfig().ProbeConnIdle.
	ProbeConnIdle time.Duration
	// SampleInterval is the period of ConnSample/SocketInfo events.
	// Default path.DefaultConfig().SampleInterval.
	SampleInterval time.Duration
	// EventBuffer is the capacity of the Events channel. Default 4096.
	EventBuffer int
	// LogLevel is the sing-box log level. Default "warn".
	LogLevel string
	// Protect, if set, is invoked on every outbound socket file descriptor
	// created by the engine before connecting or binding (e.g. Android's
	// VpnService.protect(fd)). When set, route.auto_detect_interface is
	// enabled with a platform adapter so sockets bypass the VPN without
	// fwmark or netlink.
	Protect func(fd int) error
	// Control, if set, adds the control proxy: a loopback HTTP CONNECT /
	// SOCKS5 inbound with credentials whose connections are always routed
	// to the mesh outbound, before any other route rule (TUN DNS hijack,
	// geo-split). The client reaches its authorities through it when they
	// are not reachable directly (issue #19); see Engine.ControlAddr.
	Control *ControlConfig
	// Rules, if non-nil and non-empty, adds local routing override rules
	// (direct/tunnel by domain suffix and CIDR) ahead of the built-in
	// geo-split rules and after the control-proxy, sniff, DNS-hijack, and
	// port-853 rules. Under TUN mode, any direct rule requires GeoSplit
	// (so direct sockets carry DirectMark and pass the kill switch) and
	// rejects IPv6 CIDRs when IPv4Only is set.
	Rules *rules.RuleSet

	// defaultInterface is test-only (see export_test.go); production leaves
	// it empty so sing-box tracks the host's default interface normally.
	defaultInterface string
}

// ControlConfig is the control proxy inbound.
type ControlConfig struct {
	// Listen is a loopback host:port; port 0 picks a free port.
	Listen   string
	Username string
	Password string
}

// TUNConfig is the TUN inbound. When FD is 0, the engine creates the device
// and assigns Address; when FD > 0, the engine duplicates and attaches to
// the caller-supplied TUN file descriptor (caller retains ownership of FD).
// It installs no routes (auto_route off).
type TUNConfig struct {
	// Name is the interface name, e.g. "mvtun0". Required when FD == 0.
	Name string
	// FD is an optional already-open TUN file descriptor (for example from
	// Android VpnService.Builder.establish()). When > 0, the engine uses a
	// dup of FD instead of opening Name.
	FD int
	// Stack selects the sing-tun stack ("system", "gvisor", or "mixed").
	// Empty defaults to "system".
	Stack string
	// Address is the IPv4 address and prefix of the device, e.g.
	// 198.18.0.1/29. The system stack uses the next address internally.
	Address netip.Prefix
	// MTU of the device; 0 means the sing-box default.
	MTU uint32
	// DNSServer is the resolver reached through the mesh outbound
	// (host[:port], plain DNS over TCP inside the tunnel). DNS queries to
	// port 53 that enter the TUN are answered by the engine with it.
	// Required.
	DNSServer string
	// IPv4Only answers AAAA queries with nothing (IPv6 blocked by the
	// kill switch, so applications do not wait on IPv6 first).
	IPv4Only bool
	// GeoSplit, if set, sends matching destinations DIRECT instead of
	// through the mesh outbound (docs/CLIENT.md §11.6).
	GeoSplit *GeoSplitConfig
}

// GeoSplitConfig routes destinations in two rule-set files DIRECT: their
// sockets carry DirectMark, which the caller's policy routing sends to
// the physical interface and its kill switch lets out. Names that match
// the domain rule set are resolved by DomesticDNS, outside the tunnel; all
// other names still go to TUNConfig.DNSServer through the tunnel.
type GeoSplitConfig struct {
	// IPRuleSet and DomainRuleSet are sing-box "source" rule-set files
	// (client/engine/geosplit). The engine watches them: replacing a file
	// reloads its rules.
	IPRuleSet, DomainRuleSet string
	// DirectMark is the fwmark of direct sockets. Required; it must
	// differ from the mark of the outer (entry) sockets.
	DirectMark uint32
	// DomesticDNS is the IP address of the resolver for matching names
	// (plain DNS over UDP, port 53, reached directly).
	DomesticDNS netip.Addr
}

func (c *Config) setDefaults() {
	if c.Listen == "" && c.TUN == nil {
		c.Listen = "127.0.0.1:0"
	}
	if c.ProbeLightPath == "" {
		c.ProbeLightPath = "/generate_204"
	}
	if c.ProbeDeepPath == "" {
		c.ProbeDeepPath = "/bytes?n=%d"
	}
	kc := path.DefaultConfig()
	if c.DialTimeout <= 0 {
		c.DialTimeout = kc.DialTimeout
	}
	if c.SampleInterval <= 0 {
		c.SampleInterval = kc.SampleInterval
	}
	if c.ProbeConnIdle <= 0 {
		c.ProbeConnIdle = kc.ProbeConnIdle
	}
	if c.EventBuffer <= 0 {
		c.EventBuffer = 4096
	}
	if c.LogLevel == "" {
		c.LogLevel = "warn"
	}
}

// Engine is one embedded engine instance. It implements path.Dataplane.
type Engine struct {
	cfg         Config
	box         *boxInstance
	mesh        *meshOutbound
	proxy       string
	control     string
	listenSpec  string
	controlSpec string
	autoListen  bool
	autoControl bool

	ids    atomic.Uint64 // conn, socket and probe ids share one counter
	evMu   sync.RWMutex
	events chan path.Event
	closed bool

	dropped atomic.Uint64

	lifeMu       sync.Mutex
	started      bool
	pendingSpecs []path.PathSpec
	shuttingDown bool
	probeCtx     context.Context
	stopProbes   context.CancelFunc
	probeWG      sync.WaitGroup
	stopMonitor  context.CancelFunc
	monitorDone  chan struct{}
}

var _ path.Dataplane = (*Engine)(nil)

// New builds the engine; nothing listens until Start.
func New(cfg Config) (*Engine, error) {
	cfg.setDefaults()
	if cfg.Decider == nil || cfg.Resolver == nil {
		return nil, errors.New("engine: Decider and Resolver are required")
	}
	if cfg.TUN != nil {
		if err := cfg.TUN.validate(); err != nil {
			return nil, err
		}
	}
	listen := ""
	autoListen := false
	if cfg.Listen != "" {
		var err error
		if listen, autoListen, err = resolveListen(cfg.Listen); err != nil {
			return nil, err
		}
	}
	control := ""
	controlSpec := ""
	autoControl := false
	if c := cfg.Control; c != nil {
		if c.Username == "" || c.Password == "" {
			return nil, errors.New("engine: control proxy needs credentials")
		}
		controlSpec = c.Listen
		var err error
		if control, autoControl, err = resolveListen(c.Listen); err != nil {
			return nil, err
		}
		host, _, _ := net.SplitHostPort(control)
		if ip, err := netip.ParseAddr(host); err != nil || !ip.IsLoopback() {
			return nil, fmt.Errorf("engine: control proxy %q must listen on a loopback address", c.Listen)
		}
		cc := *c
		cc.Listen = control
		cfg.Control = &cc
	}
	probeCtx, stopProbes := context.WithCancel(context.Background())
	e := &Engine{
		cfg:         cfg,
		proxy:       listen,
		control:     control,
		listenSpec:  cfg.Listen,
		controlSpec: controlSpec,
		autoListen:  autoListen,
		autoControl: autoControl,
		events:      make(chan path.Event, cfg.EventBuffer),
		probeCtx:    probeCtx,
		stopProbes:  stopProbes,
	}
	b, m, err := newBox(e, listen)
	if err != nil {
		return nil, err
	}
	e.box, e.mesh = b, m
	return e, nil
}

func (t *TUNConfig) validate() error {
	if t.FD < 0 {
		return fmt.Errorf("engine: invalid TUN fd %d", t.FD)
	}
	if t.FD == 0 && t.Name == "" || len(t.Name) > 15 {
		return fmt.Errorf("engine: invalid TUN name %q", t.Name)
	}
	switch t.Stack {
	case "", "system", "gvisor", "mixed":
	default:
		return fmt.Errorf("engine: invalid TUN stack %q", t.Stack)
	}
	if !t.Address.IsValid() || !t.Address.Addr().Is4() || t.Address.Bits() > 30 {
		return fmt.Errorf("engine: TUN address %v must be IPv4 with a prefix of /30 or shorter", t.Address)
	}
	if t.DNSServer == "" {
		return errors.New("engine: TUN needs a DNS server")
	}
	if g := t.GeoSplit; g != nil {
		if g.IPRuleSet == "" || g.DomainRuleSet == "" {
			return errors.New("engine: geo-split needs both rule-set files")
		}
		if g.DirectMark == 0 {
			return errors.New("engine: geo-split needs a direct fwmark")
		}
		if !g.DomesticDNS.IsValid() || g.DomesticDNS.IsUnspecified() {
			return errors.New("engine: geo-split needs a domestic resolver address")
		}
	}
	return nil
}

const listenBindAttempts = 8

func isAddrInUse(err error) bool {
	return err != nil && strings.Contains(err.Error(), "address already in use")
}

// resolveListen replaces port 0 with a free port so that the address is
// known before sing-box binds it. auto reports whether port 0 was requested.
func resolveListen(addr string) (resolved string, auto bool, err error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return "", false, fmt.Errorf("engine: listen %q: %w", addr, err)
	}
	if port != "0" {
		return addr, false, nil
	}
	l, err := net.Listen("tcp", net.JoinHostPort(host, "0"))
	if err != nil {
		return "", false, fmt.Errorf("engine: pick listen port: %w", err)
	}
	a := l.Addr().String()
	_ = l.Close()
	return a, true, nil
}

// ProxyAddr is the address of the local mixed (SOCKS5/HTTP) inbound, or ""
// if there is none.
func (e *Engine) ProxyAddr() string { return e.proxy }

// ControlAddr is the address of the control proxy, or "" if there is none.
func (e *Engine) ControlAddr() string { return e.control }

// Start starts the box and the sampling loop. If an auto-picked (port 0)
// mixed or control inbound port was claimed before sing-box bound it, Start
// picks a fresh free port and rebuilds the box up to listenBindAttempts times.
// An explicit non-zero port fails immediately.
func (e *Engine) Start() error {
	if err := e.startBox(); err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	e.lifeMu.Lock()
	if e.shuttingDown {
		e.lifeMu.Unlock()
		cancel()
		return errors.New("engine: closed")
	}
	e.stopMonitor = cancel
	e.monitorDone = done
	e.lifeMu.Unlock()
	go func() {
		defer close(done)
		e.mesh.monitor(ctx, e.cfg.SampleInterval)
	}()
	return nil
}

func (e *Engine) startBox() error {
	for attempt := range listenBindAttempts {
		e.lifeMu.Lock()
		if e.shuttingDown {
			e.lifeMu.Unlock()
			return errors.New("engine: closed")
		}
		curBox := e.box
		e.lifeMu.Unlock()
		err := curBox.start()
		if err == nil {
			e.lifeMu.Lock()
			shuttingDown := e.shuttingDown
			if !shuttingDown {
				e.started = true
				e.pendingSpecs = nil
			}
			e.lifeMu.Unlock()
			if shuttingDown {
				_ = curBox.close()
				return errors.New("engine: closed")
			}
			return nil
		}
		if !isAddrInUse(err) || attempt+1 == listenBindAttempts {
			return err
		}
		msg := err.Error()
		retryListen := e.autoListen && strings.Contains(msg, "inbound/mixed["+mixedTag+"]")
		retryControl := e.autoControl && strings.Contains(msg, "inbound/mixed["+controlTag+"]")
		if !retryListen && !retryControl {
			return err
		}
		_ = curBox.close()
		listen := e.proxy
		if retryListen {
			p, _, pErr := resolveListen(e.listenSpec)
			if pErr != nil {
				return pErr
			}
			listen = p
		}
		control := e.control
		if retryControl {
			p, _, pErr := resolveListen(e.controlSpec)
			if pErr != nil {
				return pErr
			}
			control = p
			cc := *e.cfg.Control
			cc.Listen = control
			e.cfg.Control = &cc
		}
		b, m, bErr := newBox(e, listen)
		if bErr != nil {
			return bErr
		}
		e.lifeMu.Lock()
		shuttingDown := e.shuttingDown
		pending := e.pendingSpecs
		e.lifeMu.Unlock()
		if shuttingDown {
			_ = b.close()
			return errors.New("engine: closed")
		}
		if len(pending) > 0 {
			if pErr := m.ensurePaths(pending); pErr != nil {
				_ = b.close()
				return pErr
			}
		}
		e.lifeMu.Lock()
		if e.shuttingDown {
			e.lifeMu.Unlock()
			_ = b.close()
			return errors.New("engine: closed")
		}
		e.box, e.mesh = b, m
		e.proxy = listen
		e.control = control
		e.lifeMu.Unlock()
	}
	return nil
}

// Shutdown stops the engine, cancels and waits for active probes, closes
// every connection and the Events channel. (Close is taken by
// path.Dataplane: it closes one connection.)
func (e *Engine) Shutdown() error {
	e.lifeMu.Lock()
	already := e.shuttingDown
	e.shuttingDown = true
	box := e.box
	stopMonitor, monitorDone := e.stopMonitor, e.monitorDone
	e.stopMonitor, e.monitorDone = nil, nil
	stopProbes := e.stopProbes
	e.lifeMu.Unlock()
	if stopProbes != nil {
		stopProbes()
	}
	if stopMonitor != nil {
		stopMonitor()
		<-monitorDone
	}
	var err error
	if !already && box != nil {
		err = box.close()
	}
	e.probeWG.Wait()
	e.evMu.Lock()
	if !e.closed {
		e.closed = true
		close(e.events)
	}
	e.evMu.Unlock()
	return err
}

// Dropped is the number of events dropped because the consumer was slow.
func (e *Engine) Dropped() uint64 { return e.dropped.Load() }

// LiveConns returns the IDs of all connections currently open in the engine.
func (e *Engine) LiveConns() []path.ConnID { return e.mesh.liveConns() }

// emit delivers an event without blocking the data path; when the buffer is
// full the event is counted in Dropped.
func (e *Engine) emit(ev path.Event) {
	e.evMu.RLock()
	defer e.evMu.RUnlock()
	if e.closed {
		return
	}
	select {
	case e.events <- ev:
	default:
		e.dropped.Add(1)
	}
}

// Events implements path.Dataplane.
func (e *Engine) Events() <-chan path.Event { return e.events }

// EnsurePaths implements path.Dataplane.
func (e *Engine) EnsurePaths(_ context.Context, specs []path.PathSpec) error {
	if err := e.mesh.ensurePaths(specs); err != nil {
		return err
	}
	e.lifeMu.Lock()
	if !e.started {
		e.pendingSpecs = slices.Clone(specs)
	}
	e.lifeMu.Unlock()
	return nil
}

// Probe implements path.Dataplane. The result arrives as a ProbeResult event.
// A probe with NewHandshake=false rides the path's pooled probe connection
// (see meshOutbound.probe) and fails with path.CauseNoConn when the path
// has no open connection to its entry.
func (e *Engine) Probe(ctx context.Context, id path.PathID, spec path.ProbeSpec) (path.ProbeID, error) {
	if !e.mesh.hasPath(id) {
		return 0, fmt.Errorf("engine: unknown path %q", id)
	}
	if e.probeTarget(id) == "" {
		return 0, errors.New("engine: no probe target configured")
	}
	// The kernel chooses the probe id and matches results by it (C10).
	pid := spec.ID
	if pid == 0 {
		pid = path.ProbeID(e.ids.Add(1))
	}
	e.lifeMu.Lock()
	if e.shuttingDown {
		e.lifeMu.Unlock()
		return 0, errors.New("engine: closed")
	}
	probeCtx := e.probeCtx
	e.probeWG.Add(1)
	e.lifeMu.Unlock()
	pctx, cancel := context.WithCancel(context.WithoutCancel(ctx))
	stop := context.AfterFunc(probeCtx, cancel)
	go func() {
		defer e.probeWG.Done()
		defer func() {
			stop()
			cancel()
		}()
		e.mesh.probe(pctx, pid, id, spec)
	}()
	return pid, nil
}

// probeTarget is the probe target of path id.
func (e *Engine) probeTarget(id path.PathID) string {
	if f := e.cfg.ProbeTargetFor; f != nil {
		if t := f(id); t != "" {
			return t
		}
	}
	return e.cfg.ProbeTarget
}

// CloseConn implements path.Dataplane: the application side sees the
// connection end at once.
func (e *Engine) CloseConn(conn path.ConnID, reason path.ReasonCode) error {
	e.mesh.closeConn(conn, reason)
	return nil
}

// ClosePath implements path.Dataplane.
func (e *Engine) ClosePath(id path.PathID, reason path.ReasonCode) error {
	e.mesh.closePath(id, reason)
	return nil
}

// Migrate implements path.Dataplane; unsupported until milestone D.
func (e *Engine) Migrate(path.ConnID, path.PathID) error { return path.ErrUnsupported }

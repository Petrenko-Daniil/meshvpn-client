// Package session puts the leak-proof pieces of client/platform/windows
// together behind platform.Session, in the order `meshvpn up` and `meshvpn
// down` need (docs/CLIENT.md §11, §12):
//
//	Lock    WFP kill switch (persistent filters: they survive the process)
//	        ... the engine creates the wintun TUN ...
//	Attach  the kill switch re-applied with the TUN's LUID, host routes to
//	        the entry endpoints via the physical gateway, split default
//	        routes (0.0.0.0/1, 128.0.0.0/1) into the TUN, then the TUN's
//	        DNS server and a DNS cache flush
//	Detach  DNS and routes removed; the kill switch stays
//	Unlock  kill switch removed: only on a clean stop
//
// The host routes live on the physical adapter, so they outlive the
// process; Attach records them in a state file before adding them, and
// Down (`meshvpn down`, after a crash) removes what the file lists, then
// the kill switch. The split routes and the DNS server live on the TUN and
// vanish with the adapter. Every Down step tolerates absent pieces, so Down
// is idempotent.
//
// Everything that touches the system is injected (Firewall, Interfaces,
// sysexec.Runner), so the order and the crash semantics are tested on any
// OS.
package session

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"sync"

	"meshvpn.local/client/platform"
	"meshvpn.local/client/platform/linux/sysexec"
	"meshvpn.local/client/platform/windows/netcfg"
	"meshvpn.local/client/platform/windows/wfp"
)

// DefaultTUN is the wintun adapter name of `meshvpn up` on Windows; the
// addresses below match the Linux client (benchmarking range, RFC 2544).
const DefaultTUN = "mvtun0"

// Default addresses: the device is .1, the system stack uses .2, the
// in-tunnel resolver is .3.
var (
	DefaultTUNAddr = netip.MustParsePrefix("198.18.0.1/29")
	DefaultDNSAddr = netip.MustParseAddr("198.18.0.3")
)

// TUNMetric is the IPv4 interface metric given to the TUN.
const TUNMetric = 1

// Firewall is the kill switch (wfp.Firewall on Windows).
type Firewall interface {
	Apply(c wfp.Config) error
	Remove() error
}

// Interfaces lists the adapters (netcfg.Interfaces on Windows).
type Interfaces func() ([]netcfg.Interface, error)

// Config is the whole system state of one session.
type Config struct {
	TUN     string
	TUNAddr netip.Prefix
	DNSAddr netip.Addr
	// App is the full path of the client executable.
	App       string
	Endpoints []wfp.Endpoint
	LAN       []netip.Prefix
	// AutoLAN recomputes the LAN allow-list from operational non-loopback
	// adapters at Lock, during Recover, and on RefreshLAN.
	AutoLAN bool
	// ExtraLAN is allowed in addition to LAN and, with AutoLAN, kept
	// through recalculation (subnets not assigned to local adapters).
	ExtraLAN []netip.Prefix
	// InboundReplies keeps connections opened from outside working.
	InboundReplies bool
	// IPv6Tunnel is false for the IPv6 block (the only mode while paths
	// carry no IPv6).
	IPv6Tunnel bool
	// StateFile records the host routes Attach added. Required.
	StateFile string
	// MonitorApp, if set, is the absolute path of an external measurement
	// service's executable that the kill switch lets through unrestricted
	// (wfp.Config.MonitorApp). Empty, the default, changes nothing.
	MonitorApp string
}

// WithDefaults fills empty fields.
func (c Config) WithDefaults() Config {
	if c.TUN == "" {
		c.TUN = DefaultTUN
	}
	if !c.TUNAddr.IsValid() {
		c.TUNAddr = DefaultTUNAddr
	}
	if !c.DNSAddr.IsValid() {
		c.DNSAddr = DefaultDNSAddr
	}
	return c
}

// Validate checks what the parts do not check themselves.
func (c Config) Validate() error {
	if !c.TUNAddr.Contains(c.DNSAddr) || c.DNSAddr == c.TUNAddr.Addr() || c.DNSAddr == c.TUNAddr.Addr().Next() {
		return fmt.Errorf("session: DNS address %v must be in %v, not the device address or the next one", c.DNSAddr, c.TUNAddr)
	}
	if c.StateFile == "" {
		return errors.New("session: StateFile is required")
	}
	for _, e := range c.Endpoints {
		if !e.Addr.Unmap().Is4() {
			return fmt.Errorf("session: entry endpoint %v: IPv6 entries are not supported on Windows yet", e.Addr)
		}
	}
	return nil
}

// KillSwitch returns the kill switch config; luid is 0 before the TUN
// exists.
func (c Config) KillSwitch(luid uint64) wfp.Config {
	return wfp.Config{
		App:            c.App,
		Endpoints:      c.Endpoints,
		TUNLUID:        luid,
		LAN:            slices.Concat(c.LAN, c.ExtraLAN),
		InboundReplies: c.InboundReplies,
		IPv6Tunnel:     c.IPv6Tunnel,
		MonitorApp:     c.MonitorApp,
	}
}

// Session applies a Config.
type Session struct {
	Runner     sysexec.Runner
	Firewall   Firewall
	Interfaces Interfaces
	Config     Config

	mu      sync.Mutex       // serializes Lock, Attach, Recover, AllowEndpoints, RefreshLAN, UpdateLAN, Detach, Unlock
	closed  bool             // set by Detach / Unlock: late changes are dropped
	tun     netcfg.Interface // set by Attach / Recover
	routes  []netcfg.Route   // added by Attach / Recover, in order
	lastLAN []netip.Prefix   // active LAN prefixes when hasLAN is true
	hasLAN  bool
}

var _ platform.Session = (*Session)(nil)

// TUNInterface is the TUN adapter found by Attach.
func (s *Session) TUNInterface() netcfg.Interface {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.tun
}

// CurrentGateway returns the active physical IPv4 default gateway outside
// s.Config.TUN. Present is false (err nil) when no default gateway is up.
func (s *Session) CurrentGateway() (platform.Gateway, error) {
	ifs, err := s.Interfaces()
	if err != nil {
		return platform.Gateway{}, err
	}
	return netcfg.CurrentGateway(ifs, s.Config.TUN), nil
}

// Lock installs (or atomically takes over) the kill switch.
func (s *Session) Lock(context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.closed = false
	s.tun = netcfg.Interface{}
	if err := s.Config.Validate(); err != nil {
		return err
	}
	ks := s.Config.KillSwitch(0)
	detected := platform.LocalLAN(s.Config.LAN)
	if s.Config.AutoLAN && len(s.Config.LAN) == 0 && s.Interfaces != nil {
		if ifs, err := s.Interfaces(); err == nil {
			detected = netcfg.LocalLAN(ifs, s.Config.TUN)
			ks.LAN = s.withExtraLAN(detected)
		}
	}
	if err := s.Firewall.Apply(ks); err != nil {
		return err
	}
	if s.Config.AutoLAN {
		s.lastLAN = s.withExtraLAN(detected)
		s.hasLAN = true
	} else {
		s.lastLAN = nil
		s.hasLAN = false
	}
	return nil
}

func (s *Session) withExtraLAN(detected []netip.Prefix) []netip.Prefix {
	return slices.Concat(detected, s.Config.ExtraLAN)
}

func (s *Session) killSwitchLocked(luid uint64) wfp.Config {
	ks := s.Config.KillSwitch(luid)
	if s.hasLAN {
		ks.LAN = slices.Clone(s.lastLAN)
	}
	return ks
}

func endpointHostAddrs(eps []wfp.Endpoint) []netip.Addr {
	var hostAddrs []netip.Addr
	seen := map[netip.Addr]bool{}
	for _, e := range eps {
		a := e.Addr.Unmap()
		if a.IsLoopback() || seen[a] {
			continue
		}
		seen[a] = true
		hostAddrs = append(hostAddrs, a)
	}
	return hostAddrs
}

func (s *Session) planRoutes(ifs []netcfg.Interface) (netcfg.Interface, []netcfg.Route, error) {
	c := s.Config
	tun, err := netcfg.Find(ifs, c.TUN)
	if err != nil {
		return netcfg.Interface{}, nil, err
	}
	if tun.Index <= 0 || tun.LUID == 0 {
		return netcfg.Interface{}, nil, fmt.Errorf("session: TUN adapter %q has invalid index %d or LUID %#x", tun.Name, tun.Index, tun.LUID)
	}
	hostAddrs := endpointHostAddrs(c.Endpoints)
	var routes []netcfg.Route
	if len(hostAddrs) > 0 {
		gw, err := netcfg.DefaultGateway(ifs, c.TUN)
		if err != nil {
			return netcfg.Interface{}, nil, err
		}
		for _, a := range hostAddrs {
			routes = append(routes, netcfg.Route{Prefix: netip.PrefixFrom(a, 32), IfIndex: gw.Index, NextHop: gw.Gateway})
		}
	}
	onLink := netip.IPv4Unspecified()
	routes = append(routes,
		netcfg.Route{Prefix: netip.MustParsePrefix("0.0.0.0/1"), IfIndex: tun.Index, NextHop: onLink},
		netcfg.Route{Prefix: netip.MustParsePrefix("128.0.0.0/1"), IfIndex: tun.Index, NextHop: onLink})
	return tun, routes, nil
}

// Attach opens the TUN in the kill switch, routes everything into it and
// points the system resolver at it.
func (s *Session) Attach(ctx context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.closed = false
	c := s.Config
	ifs, err := s.Interfaces()
	if err != nil {
		return err
	}
	tun, routes, err := s.planRoutes(ifs)
	if err != nil {
		return err
	}
	ks := s.killSwitchLocked(tun.LUID)
	if _, err := wfp.Plan(ks); err != nil {
		return err
	}
	// Recorded before any is added: a crash half-way still leaves a full
	// list for Down (including routes kept from an earlier partial Attach).
	persisted := mergeUniqueRoutes(slices.Clone(s.routes), routes)
	if err := saveState(c.StateFile, state{Routes: persisted}); err != nil {
		return err
	}
	if err := s.Firewall.Apply(ks); err != nil {
		return err
	}
	s.tun = tun
	for _, r := range routes {
		if err := netcfg.AddRoute(ctx, s.Runner, r); err != nil {
			return err
		}
		if !slices.Contains(s.routes, r) {
			s.routes = append(s.routes, r)
		}
	}
	if err := netcfg.SetMetric(ctx, s.Runner, tun.Index, TUNMetric); err != nil {
		return err
	}
	if err := netcfg.SetDNS(ctx, s.Runner, tun.Index, c.DNSAddr); err != nil {
		return err
	}
	return netcfg.FlushDNS(ctx, s.Runner)
}

// AllowEndpoints changes the entry endpoints the kill switch admits while the
// session runs, so a bundle with new entries needs no restart. It works in
// two steps, so the tunnel never loses its way to an entry: first the union
// of the old and new endpoints is admitted, with host routes for the added
// ones; then the set is narrowed to eps, and the host routes of the removed
// endpoints are deleted. A failure before the kill switch changes leaves the
// old endpoints in place. Before Attach only the kill switch is updated (the
// routes come with Attach). After Detach or Unlock it does nothing: an
// update that lost the race with a stop must not close the network again.
func (s *Session) AllowEndpoints(ctx context.Context, eps []wfp.Endpoint) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil
	}
	next := slices.Clone(eps)
	union := unionEndpoints(s.Config.Endpoints, next)
	if len(union) > len(s.Config.Endpoints) {
		if err := s.applyEndpointsLocked(ctx, union); err != nil {
			return err
		}
	}
	return s.applyEndpointsLocked(ctx, next)
}

func unionEndpoints(a, b []wfp.Endpoint) []wfp.Endpoint {
	out := slices.Clone(a)
	for _, e := range b {
		if !slices.Contains(out, e) {
			out = append(out, e)
		}
	}
	return out
}

// applyEndpointsLocked sets the admitted endpoints to eps. s.mu is held.
func (s *Session) applyEndpointsLocked(ctx context.Context, eps []wfp.Endpoint) error {
	prev := s.Config.Endpoints
	s.Config.Endpoints = slices.Clone(eps)
	if err := s.Config.Validate(); err != nil {
		s.Config.Endpoints = prev
		return err
	}
	if s.tun.Index == 0 {
		if err := s.Firewall.Apply(s.killSwitchLocked(0)); err != nil {
			s.Config.Endpoints = prev
			return err
		}
		return nil
	}
	ifs, err := s.Interfaces()
	if err != nil {
		s.Config.Endpoints = prev
		return err
	}
	tun, planned, err := s.planRoutes(ifs)
	if err != nil {
		s.Config.Endpoints = prev
		return err
	}
	ks := s.killSwitchLocked(tun.LUID)
	if _, err := wfp.Plan(ks); err != nil {
		s.Config.Endpoints = prev
		return err
	}
	// Recorded before anything changes: a crash half-way leaves a list that
	// covers the old, the added and the not yet deleted routes.
	if err := saveState(s.Config.StateFile, state{Routes: mergeUniqueRoutes(slices.Clone(s.routes), planned)}); err != nil {
		s.Config.Endpoints = prev
		return err
	}
	if err := s.Firewall.Apply(ks); err != nil {
		s.Config.Endpoints = prev
		return err
	}
	s.tun = tun
	// Host routes for new entries go in before anything is removed.
	for _, r := range planned {
		if slices.Contains(s.routes, r) {
			continue
		}
		if err := netcfg.AddRoute(ctx, s.Runner, r); err != nil {
			return err
		}
		s.routes = append(s.routes, r)
	}
	var errs []error
	var remaining []netcfg.Route
	for _, r := range s.routes {
		if r.Prefix.Bits() == 32 && !slices.Contains(planned, r) {
			if err := netcfg.DeleteRoute(ctx, s.Runner, r); err != nil {
				errs = append(errs, err)
				remaining = append(remaining, r)
			}
			continue
		}
		remaining = append(remaining, r)
	}
	s.routes = remaining
	errs = append(errs, saveState(s.Config.StateFile, state{Routes: s.routes}))
	return errors.Join(errs...)
}

// RefreshLAN recomputes LocalLAN from operational adapters and atomically
// re-applies the WFP kill switch when the LAN allow-list changed. After Detach
// or Unlock it is a no-op.
func (s *Session) RefreshLAN(ctx context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	ifs, err := s.Interfaces()
	if err != nil {
		return fmt.Errorf("session: refresh lan: %w", err)
	}
	lan := s.withExtraLAN(netcfg.LocalLAN(ifs, s.Config.TUN))
	if s.hasLAN && slices.Equal(lan, s.lastLAN) {
		return nil
	}
	return s.updateLANLocked(lan)
}

// UpdateLAN atomically updates the LAN allow-list in the WFP kill switch.
// After Detach or Unlock it is a no-op.
func (s *Session) UpdateLAN(ctx context.Context, lan []netip.Prefix) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return s.updateLANLocked(lan)
}

func (s *Session) updateLANLocked(lan []netip.Prefix) error {
	ks := s.killSwitchLocked(s.tun.LUID)
	ks.LAN = slices.Clone(lan)
	if err := s.Firewall.Apply(ks); err != nil {
		return err
	}
	s.lastLAN = slices.Clone(lan)
	s.hasLAN = true
	return nil
}

// Recover re-installs server bypass routes, split default routes, TUN metric,
// and DNS after a default gateway change or sleep/resume without removing or
// weakening the WFP kill switch. When Config.AutoLAN is true, it also updates
// the WFP LAN allow-list from the current operational adapters if it changed.
//
// New routes are persisted in a union with prior routes and added BEFORE
// stale routes are deleted so there is no window without a bypass route (nor
// lost cleanup state on crash).
func (s *Session) Recover(ctx context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil
	}
	c := s.Config
	ifs, err := s.Interfaces()
	if err != nil {
		return err
	}
	tun, newRoutes, err := s.planRoutes(ifs)
	if err != nil {
		return err
	}
	var stale []netcfg.Route
	for _, r := range s.routes {
		if !slices.Contains(newRoutes, r) {
			stale = append(stale, r)
		}
	}
	// Persist union before making any OS route change so Down can clean up
	// both old and new routes if the process crashes mid-recovery.
	persisted := mergeUniqueRoutes(slices.Clone(s.routes), newRoutes)
	if err := saveState(c.StateFile, state{Routes: persisted}); err != nil {
		return err
	}
	var nextLAN []netip.Prefix
	lanChanged := false
	if c.AutoLAN {
		nextLAN = s.withExtraLAN(netcfg.LocalLAN(ifs, c.TUN))
		lanChanged = !s.hasLAN || !slices.Equal(nextLAN, s.lastLAN)
	}
	if tun.LUID != s.tun.LUID || lanChanged {
		ks := s.killSwitchLocked(tun.LUID)
		if lanChanged {
			ks.LAN = nextLAN
		}
		if err := s.Firewall.Apply(ks); err != nil {
			return err
		}
		if lanChanged {
			s.lastLAN = nextLAN
			s.hasLAN = true
		}
	}
	s.tun = tun
	for _, r := range newRoutes {
		if err := netcfg.AddRoute(ctx, s.Runner, r); err != nil {
			return err
		}
		if !slices.Contains(s.routes, r) {
			s.routes = append(s.routes, r)
		}
	}
	var errs []error
	var stillPresent []netcfg.Route
	for i := len(stale) - 1; i >= 0; i-- {
		if err := netcfg.DeleteRoute(ctx, s.Runner, stale[i]); err != nil {
			errs = append(errs, err)
			stillPresent = append(stillPresent, stale[i])
		}
	}
	slices.Reverse(stillPresent)
	s.routes = mergeUniqueRoutes(slices.Clone(newRoutes), stillPresent)
	if len(stale) > 0 {
		if err := saveState(c.StateFile, state{Routes: s.routes}); err != nil {
			errs = append(errs, err)
		}
	}
	if err := netcfg.SetMetric(ctx, s.Runner, tun.Index, TUNMetric); err != nil {
		errs = append(errs, err)
	}
	if err := netcfg.SetDNS(ctx, s.Runner, tun.Index, c.DNSAddr); err != nil {
		errs = append(errs, err)
	}
	if err := netcfg.FlushDNS(ctx, s.Runner); err != nil {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

// Detach removes the resolver setting and the routes. The kill switch
// stays: until Unlock nothing leaves outside the tunnel.
func (s *Session) Detach(ctx context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.closed = true
	var errs []error
	if s.tun.Index > 0 {
		errs = append(errs, netcfg.ClearDNS(ctx, s.Runner, s.tun.Index))
		s.tun = netcfg.Interface{}
	}
	// Reverse order: the split routes into the TUN go before the host
	// routes that keep the entries reachable.
	var remaining []netcfg.Route
	for i := len(s.routes) - 1; i >= 0; i-- {
		if err := netcfg.DeleteRoute(ctx, s.Runner, s.routes[i]); err != nil {
			errs = append(errs, err)
			remaining = append(remaining, s.routes[i])
		}
	}
	slices.Reverse(remaining)
	s.routes = remaining
	if len(remaining) == 0 {
		errs = append(errs, removeState(s.Config.StateFile))
	}
	errs = append(errs, netcfg.FlushDNS(ctx, s.Runner))
	return errors.Join(errs...)
}

// Unlock removes the kill switch, opening the network.
func (s *Session) Unlock(context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.closed = true
	return s.Firewall.Remove()
}

// Down removes everything a session may have left: the host routes listed
// in the state file, then the kill switch. Absent pieces are fine; route
// deletions are best-effort (the adapter they were on may be gone). Even
// if the state file is corrupt, the kill switch is still removed while
// keeping the corrupt file for inspection.
func Down(ctx context.Context, run sysexec.Runner, fw Firewall, stateFile string) error {
	st, loadErr := loadState(stateFile)
	for i := len(st.Routes) - 1; i >= 0; i-- {
		_ = netcfg.DeleteRoute(ctx, run, st.Routes[i])
	}
	_ = netcfg.FlushDNS(ctx, run)
	var rmErr error
	if loadErr == nil {
		rmErr = removeState(stateFile)
	}
	return errors.Join(loadErr, rmErr, fw.Remove())
}

type state struct {
	Routes []netcfg.Route `json:"routes"`
}

func saveState(path string, st state) error {
	b, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	dir := filepath.Dir(path)
	if err := ensureStateDir(dir); err != nil {
		return fmt.Errorf("session: state dir: %w", err)
	}
	f, err := createTempPrivateFile(dir, "."+filepath.Base(path)+".tmp-")
	if err != nil {
		return fmt.Errorf("session: state: %w", err)
	}
	tmp := f.Name()
	cleanup := func() {
		_ = f.Close()
		_ = os.Remove(tmp)
	}
	if _, err := f.Write(append(b, '\n')); err != nil {
		cleanup()
		return fmt.Errorf("session: state: %w", err)
	}
	if err := f.Sync(); err != nil {
		cleanup()
		return fmt.Errorf("session: state: %w", err)
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("session: state: %w", err)
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("session: state: %w", err)
	}
	return nil
}

func loadState(path string) (state, error) {
	var st state
	b, err := os.ReadFile(path) //nolint:gosec // path chosen by the caller (service state dir)
	if errors.Is(err, fs.ErrNotExist) {
		return st, nil
	}
	if err != nil {
		return st, fmt.Errorf("session: state: %w", err)
	}
	if err := json.Unmarshal(b, &st); err != nil {
		return st, fmt.Errorf("session: state %s: %w", path, err)
	}
	return st, nil
}

func mergeUniqueRoutes(dst, src []netcfg.Route) []netcfg.Route {
	for _, r := range src {
		if !slices.Contains(dst, r) {
			dst = append(dst, r)
		}
	}
	return dst
}

func removeState(path string) error {
	if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("session: state: %w", err)
	}
	return nil
}

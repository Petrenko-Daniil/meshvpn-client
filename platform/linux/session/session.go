//go:build linux && !android

// Package session puts the leak-proof pieces of client/platform/linux
// together in the order `meshvpn up` and `meshvpn down` need
// (docs/CLIENT.md §11, §12):
//
//	Lock    kill switch (before any network action; survives the process)
//	        ... the engine creates the TUN ...
//	Attach  policy routing into the TUN, then the system resolver
//	Detach  resolver and routing removed; the kill switch stays
//	Unlock  kill switch removed: only on a clean stop
//
// Down does Detach and Unlock for leftovers of a process that is gone
// (kill -9, a crash, a failed start); every step tolerates absent pieces,
// so it is idempotent.
package session

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"meshvpn.local/client/platform"
	"meshvpn.local/client/platform/linux/dns"
	"meshvpn.local/client/platform/linux/killswitch"
	"meshvpn.local/client/platform/linux/routes"
	"meshvpn.local/client/platform/linux/sysexec"
)

// rollbackTimeout bounds route cleanup after Attach fails DNS setup.
const rollbackTimeout = 5 * time.Second

// Defaults of `meshvpn up`.
const (
	DefaultTUN  = "mvtun0"
	DefaultMark = 0x4d56 // "MV"; also the routing table and rule priority
	// DefaultDirectMark marks the engine's direct (geo-split) sockets.
	DefaultDirectMark = 0x4d57
)

// Default addresses of the TUN: the device is .1, the system stack uses
// .2 internally, the in-tunnel resolver address is .3 (benchmarking range,
// RFC 2544, unused on real networks).
var (
	DefaultTUNAddr = netip.MustParsePrefix("198.18.0.1/29")
	DefaultDNSAddr = netip.MustParseAddr("198.18.0.3")
)

// Config is the whole system state of one session.
type Config struct {
	TUN     string
	TUNAddr netip.Prefix
	// DNSAddr is the resolver address inside the TUN; all port-53 queries
	// of the host are redirected to it.
	DNSAddr netip.Addr
	Mark    uint32
	// Table and Priority of the policy routing; 0 means the routes defaults.
	Table, Priority int
	Endpoints       []killswitch.Endpoint
	// LAN is the allow-list outside the TUN; empty means no LAN access.
	LAN []netip.Prefix
	// AutoLAN keeps lan4/lan6 sets installed (even when LAN starts empty,
	// e.g. at boot before DHCP) and recomputes them during Recover by
	// atomically swapping only the lan4/lan6 sets when host interface
	// addresses change.
	AutoLAN bool
	// ExtraLAN is allowed in addition to LAN and, with AutoLAN, kept
	// through recalculation: subnets the interfaces do not show (routed
	// ones, public or CGNAT addresses).
	ExtraLAN []netip.Prefix
	// InboundReplies keeps new inbound connections from the LAN allow-list
	// (and InboundPorts, if set) working.
	InboundReplies bool
	// InboundPorts optionally lists TCP ports allowed to accept new inbound
	// connections (pure TCP SYN only) from outside the LAN allow-list when
	// InboundReplies is true (e.g. 22 for SSH).
	InboundPorts []uint16
	IPv6         killswitch.IPv6Mode
	// DirectMark, if non-zero, enables geo-split: sockets with this mark
	// bypass the TUN (policy rule) and the kill switch (IPv4, no DNS
	// except port 53 of DirectDNS). See docs/CLIENT.md §11.6.
	DirectMark uint32
	// DirectDNS is the domestic resolver that direct sockets may query.
	DirectDNS netip.Addr
	// MonitorMark, if non-zero, lets sockets with this fwmark (an external
	// measurement service) bypass both the TUN and the kill switch. Zero,
	// the default, changes nothing.
	MonitorMark uint32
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
	if c.Mark == 0 {
		c.Mark = DefaultMark
	}
	return c
}

// Validate checks what the parts do not check themselves.
func (c Config) Validate() error {
	if !c.TUNAddr.Contains(c.DNSAddr) || c.DNSAddr == c.TUNAddr.Addr() || c.DNSAddr == c.TUNAddr.Addr().Next() {
		return fmt.Errorf("session: DNS address %v must be in %v, not the device address or the next one", c.DNSAddr, c.TUNAddr)
	}
	return nil
}

// KillSwitch returns the kill switch config of the session.
func (c Config) KillSwitch() killswitch.Config {
	return killswitch.Config{
		TUN:                 c.TUN,
		Mark:                c.Mark,
		Endpoints:           c.Endpoints,
		AllowLAN:            c.AutoLAN || len(c.LAN) > 0 || len(c.ExtraLAN) > 0,
		LAN:                 slices.Concat(c.LAN, c.ExtraLAN),
		DynamicLAN:          c.AutoLAN,
		IPv6:                c.IPv6,
		AllowInboundReplies: c.InboundReplies,
		InboundPorts:        c.InboundPorts,
		DNSRedirect:         c.DNSAddr,
		DirectMark:          c.DirectMark,
		DirectDNS:           c.DirectDNS,
		MonitorMark:         c.MonitorMark,
	}
}

// Routes returns the policy routing config of the session.
func (c Config) Routes() routes.Config {
	return routes.Config{
		TUN: c.TUN, Mark: c.Mark, Table: c.Table, Priority: c.Priority,
		IPv6: c.IPv6 == killswitch.IPv6Tunnel, DirectMark: c.DirectMark,
		MonitorMark: c.MonitorMark,
	}
}

// Session applies a Config through a Runner.
type Session struct {
	Runner sysexec.Runner
	Config Config
	// DNSMode is set by Attach and Recover.
	DNSMode dns.Mode
	// InterfacePrefixes returns non-loopback, up interface addresses
	// (excluding tun) for AutoLAN recalculation. Nil uses net.Interfaces.
	InterfacePrefixes func(tun string) ([]netip.Prefix, error)

	mu        sync.Mutex // serializes changes of the kill switch, routes and DNS, and guards Config.Endpoints
	lastLAN   []netip.Prefix
	hasLAN    bool
	stopWatch func()
}

// CurrentGateway returns the active physical IPv4 default gateway outside
// s.Config.TUN.
func (s *Session) CurrentGateway() (platform.Gateway, error) {
	return routes.CurrentDefaultGateway(s.Config.TUN)
}

// Lock installs (or atomically replaces) the kill switch.
func (s *Session) Lock(ctx context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.Config.Validate(); err != nil {
		return err
	}
	ksCfg := s.Config.KillSwitch()
	detected := LocalLAN(s.Config.LAN)
	if s.Config.AutoLAN && len(s.Config.LAN) == 0 {
		if addrs, err := s.interfacePrefixes(); err == nil {
			detected = LocalLAN(addrs)
			ksCfg.LAN = s.withExtraLAN(detected)
		}
	}
	if err := (killswitch.KillSwitch{Runner: s.Runner}).Apply(ctx, ksCfg); err != nil {
		return err
	}
	if s.Config.AutoLAN {
		s.lastLAN = s.withExtraLAN(detected)
		s.hasLAN = true
	}
	// Restarting a running watcher here would deadlock on s.mu; it reads the
	// current state anyway.
	if s.stopWatch == nil {
		s.stopWatch = (killswitch.KillSwitch{Runner: s.Runner}).Watch(context.Background(), ksCfg.Table, s.reapplyKillSwitch)
	}
	return nil
}

// Attach routes everything into the TUN (which must exist) and points the
// system resolver at it. If DNS setup fails, the routes are rolled back so
// no orphaned policy rules remain.
func (s *Session) Attach(ctx context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := (routes.Routes{Runner: s.Runner}).Apply(ctx, s.Config.Routes()); err != nil {
		return err
	}
	mode, err := dns.Setup(ctx, s.Runner, s.Config.TUN, []netip.Addr{s.Config.DNSAddr})
	s.DNSMode = mode
	if err != nil {
		rbCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), rollbackTimeout)
		rmErr := (routes.Routes{Runner: s.Runner}).Remove(rbCtx, s.Config.Routes())
		cancel()
		if rmErr != nil {
			return errors.Join(err, rmErr)
		}
		return err
	}
	return nil
}

// Recover re-installs the policy routing rules (including fwmark server
// bypass) and DNS settings after a default gateway change or sleep/resume.
// When Config.AutoLAN is true, it also recomputes LAN prefixes from host
// interfaces and atomically swaps only the lan4/lan6 sets if they changed.
// The kill switch table and its endpoint sets are never removed or replaced
// (keeping the host fail-closed throughout).
// Unlike Attach, a transient DNS failure does not roll back the routes:
// nftables DNAT keeps DNS fail-closed inside the tunnel until a retry
// succeeds.
func (s *Session) Recover(ctx context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	var lanErr error
	if s.Config.AutoLAN {
		lanErr = s.refreshLANLocked(ctx)
	}
	if err := (routes.Routes{Runner: s.Runner}).Apply(ctx, s.Config.Routes()); err != nil {
		return errors.Join(err, lanErr)
	}
	mode, err := dns.Setup(ctx, s.Runner, s.Config.TUN, []netip.Addr{s.Config.DNSAddr})
	s.DNSMode = mode
	return errors.Join(err, lanErr)
}

// RefreshLAN recomputes LocalLAN from host interfaces and atomically swaps
// only the lan4/lan6 sets of the installed kill switch when the set changed.
func (s *Session) RefreshLAN(ctx context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.refreshLANLocked(ctx)
}

// UpdateLAN atomically swaps only the lan4/lan6 sets of the installed kill
// switch table to lan.
func (s *Session) UpdateLAN(ctx context.Context, lan []netip.Prefix) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.updateLANLocked(ctx, lan)
}

// UpdateEndpoints replaces the entry endpoints of the session and of the
// installed kill switch (a bundle update). The new list is recorded even if
// applying it fails, so that a later re-apply of the table converges to it; an
// invalid list changes nothing. It never creates the table.
func (s *Session) UpdateEndpoints(ctx context.Context, eps []killswitch.Endpoint) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	table := s.Config.KillSwitch().Table
	if _, err := killswitch.RenderUpdate(table, eps); err != nil {
		return err
	}
	s.Config.Endpoints = slices.Clone(eps)
	return (killswitch.KillSwitch{Runner: s.Runner}).Update(ctx, table, eps)
}

func (s *Session) refreshLANLocked(ctx context.Context) error {
	addrs, err := s.interfacePrefixes()
	if err != nil {
		return fmt.Errorf("session: refresh lan: %w", err)
	}
	lan := s.withExtraLAN(LocalLAN(addrs))
	if s.hasLAN && slices.Equal(lan, s.lastLAN) {
		return nil
	}
	return s.updateLANLocked(ctx, lan)
}

func (s *Session) withExtraLAN(detected []netip.Prefix) []netip.Prefix {
	return slices.Concat(detected, s.Config.ExtraLAN)
}

func (s *Session) updateLANLocked(ctx context.Context, lan []netip.Prefix) error {
	table := s.Config.KillSwitch().Table
	if err := (killswitch.KillSwitch{Runner: s.Runner}).UpdateLAN(ctx, table, lan); err != nil {
		return err
	}
	s.lastLAN = slices.Clone(lan)
	s.hasLAN = true
	return nil
}

func (s *Session) interfacePrefixes() ([]netip.Prefix, error) {
	if s.InterfacePrefixes != nil {
		return s.InterfacePrefixes(s.Config.TUN)
	}
	return hostInterfacePrefixes(s.Config.TUN)
}

func hostInterfacePrefixes(tun string) ([]netip.Prefix, error) {
	ifs, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	var out []netip.Prefix
	for _, i := range ifs {
		if i.Flags&net.FlagLoopback != 0 || i.Flags&net.FlagUp == 0 || i.Name == tun {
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
	return out, nil
}

// Detach removes the resolver settings and the routing. The kill switch
// stays: until Unlock nothing leaves outside the tunnel.
func (s *Session) Detach(ctx context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	var errs []error
	if s.DNSMode == dns.ModeResolved {
		errs = append(errs, dns.Resolved{Runner: s.Runner}.Revert(ctx, s.Config.TUN))
	}
	errs = append(errs, routes.Routes{Runner: s.Runner}.Remove(ctx, s.Config.Routes()))
	return errors.Join(errs...)
}

// reapplyKillSwitch restores the table from the current session state.
func (s *Session) reapplyKillSwitch(ctx context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	cfg := s.Config.KillSwitch()
	if s.hasLAN {
		cfg.LAN = s.lastLAN
	}
	return (killswitch.KillSwitch{Runner: s.Runner}).Apply(ctx, cfg)
}

// Unlock removes the kill switch, opening the network.
func (s *Session) Unlock(ctx context.Context) error {
	s.mu.Lock()
	stop := s.stopWatch
	s.stopWatch = nil
	table := s.Config.KillSwitch().Table
	s.mu.Unlock()
	if stop != nil {
		stop() // outside s.mu: a running re-apply takes it
	}
	return killswitch.KillSwitch{Runner: s.Runner}.Remove(ctx, table)
}

// Down removes everything a session may have left: resolver settings, a
// stale TUN, the routing and the kill switch. Absent pieces are fine; real
// errors are collected while every remaining cleanup step still runs.
func Down(ctx context.Context, r sysexec.Runner, c Config) error {
	c = c.WithDefaults()
	s := &Session{Runner: r, Config: c}
	var errs []error
	// The link and its resolver settings normally vanish with the process.
	_, err := r.Run(ctx, "", "ip", "link", "show", "dev", c.TUN)
	switch {
	case err == nil:
		if (dns.Resolved{Runner: r}).Available(ctx) {
			if rerr := (dns.Resolved{Runner: r}).Revert(ctx, c.TUN); rerr != nil {
				errs = append(errs, rerr)
			}
		}
		if _, derr := r.Run(ctx, "", "ip", "link", "del", "dev", c.TUN); derr != nil && !isAbsentDeviceError(derr) {
			errs = append(errs, fmt.Errorf("session: delete %s: %w", c.TUN, derr))
		}
	case !isAbsentDeviceError(err):
		errs = append(errs, fmt.Errorf("session: inspect %s: %w", c.TUN, err))
	}
	errs = append(errs,
		routes.Routes{Runner: r}.Remove(ctx, c.Routes()),
		s.Unlock(ctx),
	)
	return errors.Join(errs...)
}

func isAbsentDeviceError(err error) bool {
	var ee *sysexec.ExitError
	if !errors.As(err, &ee) {
		return false
	}
	s := strings.ToLower(ee.Stderr)
	return strings.Contains(s, "does not exist") ||
		strings.Contains(s, "cannot find device") ||
		strings.Contains(s, "no such device") ||
		strings.Contains(s, "no such file or directory")
}

// LocalLAN returns the masked prefixes of the given interface addresses
// that lie in private or link-local ranges, sorted and deduplicated. The
// caller passes the addresses of every interface except loopback and the
// TUN.
func LocalLAN(addrs []netip.Prefix) []netip.Prefix {
	return platform.LocalLAN(addrs)
}

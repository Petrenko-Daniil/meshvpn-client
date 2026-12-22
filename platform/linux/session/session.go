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
	"net/netip"
	"slices"
	"strings"
	"time"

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
	// InboundReplies keeps connections opened from outside (SSH) working.
	InboundReplies bool
	IPv6           killswitch.IPv6Mode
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
		AllowLAN:            len(c.LAN) > 0,
		LAN:                 c.LAN,
		IPv6:                c.IPv6,
		AllowInboundReplies: c.InboundReplies,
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
	// DNSMode is set by Attach.
	DNSMode dns.Mode
}

// Lock installs (or atomically replaces) the kill switch.
func (s *Session) Lock(ctx context.Context) error {
	if err := s.Config.Validate(); err != nil {
		return err
	}
	return killswitch.KillSwitch{Runner: s.Runner}.Apply(ctx, s.Config.KillSwitch())
}

// Attach routes everything into the TUN (which must exist) and points the
// system resolver at it. If DNS setup fails, the routes are rolled back so
// no orphaned policy rules remain.
func (s *Session) Attach(ctx context.Context) error {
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

// Detach removes the resolver settings and the routing. The kill switch
// stays: until Unlock nothing leaves outside the tunnel.
func (s *Session) Detach(ctx context.Context) error {
	var errs []error
	if s.DNSMode == dns.ModeResolved {
		errs = append(errs, dns.Resolved{Runner: s.Runner}.Revert(ctx, s.Config.TUN))
	}
	errs = append(errs, routes.Routes{Runner: s.Runner}.Remove(ctx, s.Config.Routes()))
	return errors.Join(errs...)
}

// Unlock removes the kill switch, opening the network.
func (s *Session) Unlock(ctx context.Context) error {
	return killswitch.KillSwitch{Runner: s.Runner}.Remove(ctx, s.Config.KillSwitch().Table)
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

// privateRanges bound the automatic LAN allow-list: a connected prefix is
// allowed only inside them, so a public address on an interface never
// opens its whole subnet.
var privateRanges = killswitch.DefaultLAN

// LocalLAN returns the masked prefixes of the given interface addresses
// that lie in private or link-local ranges, sorted and deduplicated. The
// caller passes the addresses of every interface except loopback and the
// TUN.
func LocalLAN(addrs []netip.Prefix) []netip.Prefix {
	var out []netip.Prefix
	for _, a := range addrs {
		p := a.Masked()
		if !p.IsValid() {
			continue
		}
		for _, r := range privateRanges {
			if r.Bits() <= p.Bits() && r.Contains(p.Addr()) {
				out = append(out, p)
				break
			}
		}
	}
	slices.SortFunc(out, func(a, b netip.Prefix) int {
		if r := a.Addr().Compare(b.Addr()); r != 0 {
			return r
		}
		return a.Bits() - b.Bits()
	})
	return slices.Compact(out)
}

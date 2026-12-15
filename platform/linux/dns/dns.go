// Package dns points the system resolver at the tunnel (docs/CLIENT.md
// §11.2).
//
// With systemd-resolved, the TUN link gets the tunnel's DNS servers, the
// routing domain "~." (all names) and the default route, so every lookup
// through resolved goes into the TUN. Without resolved nothing is rewritten:
// the kill switch already drops DNS (53/853) outside the TUN, and the engine
// answers DNS inside the tunnel.
package dns

import (
	"context"
	"fmt"
	"net/netip"
	"regexp"

	"meshvpn.local/client/platform/linux/sysexec"
)

// Mode says how DNS is kept inside the tunnel.
type Mode int

const (
	// ModeBlockOnly relies on the kill switch's DNS block and engine DNS.
	ModeBlockOnly Mode = iota
	// ModeResolved configured systemd-resolved for the TUN link.
	ModeResolved
)

func (m Mode) String() string {
	if m == ModeResolved {
		return "resolved"
	}
	return "block-only"
}

var ifaceRe = regexp.MustCompile(`^[a-zA-Z0-9_.-]{1,15}$`)

// Resolved configures systemd-resolved through resolvectl.
type Resolved struct {
	Runner sysexec.Runner
}

// Available reports whether systemd-resolved is running.
func (r Resolved) Available(ctx context.Context) bool {
	_, err := r.Runner.Run(ctx, "", "resolvectl", "--no-pager", "status")
	return err == nil
}

// Commands returns the resolvectl invocations for the link (pure).
func Commands(link string, servers []netip.Addr) ([][]string, error) {
	if !ifaceRe.MatchString(link) {
		return nil, fmt.Errorf("dns: invalid link name %q", link)
	}
	if len(servers) == 0 {
		return nil, fmt.Errorf("dns: no DNS servers for %s", link)
	}
	dnsCmd := []string{"dns", link}
	for _, s := range servers {
		if !s.IsValid() {
			return nil, fmt.Errorf("dns: invalid server address")
		}
		dnsCmd = append(dnsCmd, s.String())
	}
	return [][]string{
		dnsCmd,
		{"domain", link, "~."},
		{"default-route", link, "yes"},
		{"llmnr", link, "no"},
		{"mdns", link, "no"},
		{"dnsovertls", link, "no"}, // DoH/DoT happen inside the tunnel, in the engine
	}, nil
}

// Configure applies Commands to resolved.
func (r Resolved) Configure(ctx context.Context, link string, servers []netip.Addr) error {
	cmds, err := Commands(link, servers)
	if err != nil {
		return err
	}
	for _, c := range cmds {
		if _, err := r.Runner.Run(ctx, "", "resolvectl", c...); err != nil {
			return fmt.Errorf("dns: resolvectl %v: %w", c, err)
		}
	}
	return nil
}

// Revert drops the per-link settings (they also vanish with the TUN).
func (r Resolved) Revert(ctx context.Context, link string) error {
	if !ifaceRe.MatchString(link) {
		return fmt.Errorf("dns: invalid link name %q", link)
	}
	if _, err := r.Runner.Run(ctx, "", "resolvectl", "revert", link); err != nil {
		return fmt.Errorf("dns: revert: %w", err)
	}
	return nil
}

// Setup configures resolved if it is present and otherwise falls back to
// ModeBlockOnly without touching resolv.conf.
func Setup(ctx context.Context, r sysexec.Runner, link string, servers []netip.Addr) (Mode, error) {
	res := Resolved{Runner: r}
	if !res.Available(ctx) {
		if _, err := Commands(link, servers); err != nil {
			return ModeBlockOnly, err
		}
		return ModeBlockOnly, nil
	}
	if err := res.Configure(ctx, link, servers); err != nil {
		return ModeBlockOnly, err
	}
	return ModeResolved, nil
}

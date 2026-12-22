//go:build linux && !android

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
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"time"

	"meshvpn.local/client/platform/linux/sysexec"
)

// rollbackTimeout bounds the revert after a partial Configure failure.
const rollbackTimeout = 5 * time.Second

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
	ok, _ := r.checkAvailable(ctx)
	return ok
}

// checkAvailable distinguishes an unavailable systemd-resolved from context
// cancellation or deadline errors.
func (r Resolved) checkAvailable(ctx context.Context) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, fmt.Errorf("dns: %w", err)
	}
	_, err := r.Runner.Run(ctx, "", "resolvectl", "--no-pager", "status")
	if err == nil {
		return true, nil
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return false, fmt.Errorf("dns: %w", err)
	}
	return false, nil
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

// Configure applies Commands to resolved. If a step fails after earlier
// steps changed the link, it reverts the link so no partial settings remain.
func (r Resolved) Configure(ctx context.Context, link string, servers []netip.Addr) error {
	cmds, err := Commands(link, servers)
	if err != nil {
		return err
	}
	for i, c := range cmds {
		if _, err := r.Runner.Run(ctx, "", "resolvectl", c...); err != nil {
			cfgErr := fmt.Errorf("dns: resolvectl %v: %w", c, err)
			if i > 0 {
				rbCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), rollbackTimeout)
				revErr := r.Revert(rbCtx, link)
				cancel()
				if revErr != nil {
					return errors.Join(cfgErr, revErr)
				}
			}
			return cfgErr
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
	if _, err := Commands(link, servers); err != nil {
		return ModeBlockOnly, err
	}
	res := Resolved{Runner: r}
	ok, err := res.checkAvailable(ctx)
	if err != nil {
		return ModeBlockOnly, err
	}
	if !ok {
		return ModeBlockOnly, nil
	}
	if err := res.Configure(ctx, link, servers); err != nil {
		return ModeBlockOnly, err
	}
	return ModeResolved, nil
}

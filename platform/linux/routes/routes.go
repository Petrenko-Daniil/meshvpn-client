//go:build linux && !android

// Package routes sends all traffic into the TUN with fwmark-based policy
// routing, except the engine's own outer sockets (docs/CLIENT.md §11.1).
//
// The layout follows wg-quick:
//
//	rule priority P-1: lookup main suppress_prefixlength 0  (LAN and connected routes, never the default route)
//	rule priority P:   not fwmark MARK lookup TABLE         (everything unmarked)
//	TABLE:             default dev TUN
//
// With DirectMark (geo-split, docs/CLIENT.md §11.6) one more rule sends
// the engine's direct sockets to the main table, default route included:
//
//	rule priority P-2: fwmark DIRECT lookup main
//
// With MonitorMark (opt-in, for an external measurement service) one more
// rule sends that service's sockets to the main table as well, so they
// measure the physical network instead of the tunnel:
//
//	rule priority P-3: fwmark MONITOR lookup main
//
// Packets the engine marks with MARK (SO_MARK on its dials to entries) skip
// rule P and leave by the main table's default route, so the tunnel never
// loops into itself. The kill switch then decides whether they may leave.
//
// The TUN routes disappear with the TUN device; the rules are removed by
// Remove (they are harmless without the TUN: their table is empty).
package routes

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"meshvpn.local/client/platform/linux/sysexec"
)

// rollbackTimeout bounds route cleanup after a partial Apply failure.
const rollbackTimeout = 5 * time.Second

// Defaults: "MV" in ASCII.
const (
	DefaultTable    = 0x4d56
	DefaultPriority = 0x4d56
)

// Config describes the policy routing.
type Config struct {
	TUN string
	// Mark is the engine's outer-socket fwmark. Required (non-zero).
	Mark uint32
	// Table and Priority default to DefaultTable and DefaultPriority.
	Table    int
	Priority int
	// IPv6 routes IPv6 into the TUN as well (killswitch.IPv6Tunnel).
	IPv6 bool
	// DirectMark, if non-zero, is the fwmark of the engine's direct
	// (geo-split) sockets; they bypass the TUN. It must differ from Mark.
	DirectMark uint32
	// MonitorMark, if non-zero, is the fwmark of an external measurement
	// service's sockets; they bypass the TUN. It must differ from Mark and
	// DirectMark. Zero (the default) adds no rule.
	MonitorMark uint32
}

var ifaceRe = regexp.MustCompile(`^[a-zA-Z0-9_.-]{1,15}$`)

func (c Config) normalize() (Config, error) {
	if !ifaceRe.MatchString(c.TUN) {
		return c, fmt.Errorf("routes: invalid TUN interface name %q", c.TUN)
	}
	if c.Mark == 0 {
		return c, fmt.Errorf("routes: fwmark must be non-zero")
	}
	if c.Table == 0 {
		c.Table = DefaultTable
	}
	if c.Priority == 0 {
		c.Priority = DefaultPriority
	}
	if c.Table < 1 || c.Table > 0x7fffffff || c.Table == 253 || c.Table == 254 || c.Table == 255 {
		return c, fmt.Errorf("routes: invalid table %d", c.Table)
	}
	if c.DirectMark != 0 && c.DirectMark == c.Mark {
		return c, fmt.Errorf("routes: direct fwmark equals the outer-socket fwmark")
	}
	if c.MonitorMark != 0 && (c.MonitorMark == c.Mark || c.MonitorMark == c.DirectMark) {
		return c, fmt.Errorf("routes: monitor fwmark equals the outer-socket or direct fwmark")
	}
	if c.Priority < 4 || c.Priority > 32765 {
		return c, fmt.Errorf("routes: invalid priority %d", c.Priority)
	}
	return c, nil
}

// Render returns `ip -batch` scripts that install the routing for IPv4 and,
// if enabled, IPv6 (empty otherwise).
func Render(cfg Config) (v4, v6 string, err error) {
	c, err := cfg.normalize()
	if err != nil {
		return "", "", err
	}
	script := func() string {
		var b strings.Builder
		fmt.Fprintf(&b, "route replace default dev %s table %d\n", c.TUN, c.Table)
		if c.MonitorMark != 0 {
			fmt.Fprintf(&b, "rule add fwmark 0x%x table main priority %d\n", c.MonitorMark, c.Priority-3)
		}
		if c.DirectMark != 0 {
			fmt.Fprintf(&b, "rule add fwmark 0x%x table main priority %d\n", c.DirectMark, c.Priority-2)
		}
		fmt.Fprintf(&b, "rule add table main suppress_prefixlength 0 priority %d\n", c.Priority-1)
		fmt.Fprintf(&b, "rule add not fwmark 0x%x table %d priority %d\n", c.Mark, c.Table, c.Priority)
		return b.String()
	}
	v4 = script()
	if c.IPv6 {
		v6 = script()
	}
	return v4, v6, nil
}

// renderRemove returns a script that deletes everything Render installs,
// the direct and monitor rules included whether or not they are configured
// (leftovers of an earlier session).
func renderRemove(c Config) string {
	return fmt.Sprintf("rule del priority %d\nrule del priority %d\nrule del priority %d\nrule del priority %d\nroute flush table %d\n",
		c.Priority, c.Priority-1, c.Priority-2, c.Priority-3, c.Table)
}

// Routes installs and removes the policy routing through a Runner.
type Routes struct {
	Runner sysexec.Runner
}

// Apply replaces any previous installation (e.g. left by a crash). If
// installing fails halfway, the partial rules and table are rolled back.
func (r Routes) Apply(ctx context.Context, cfg Config) error {
	c, err := cfg.normalize()
	if err != nil {
		return err
	}
	v4, v6, err := Render(c)
	if err != nil {
		return err
	}
	if err := r.remove(ctx, c); err != nil {
		return fmt.Errorf("routes: clean previous: %w", err)
	}
	if _, err := r.Runner.Run(ctx, v4, "ip", "-4", "-batch", "-"); err != nil {
		applyErr := fmt.Errorf("routes: apply ipv4: %w", err)
		rbCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), rollbackTimeout)
		rbErr := r.removeFamily(rbCtx, c, "-4")
		cancel()
		if rbErr != nil {
			return errors.Join(applyErr, fmt.Errorf("routes: rollback: %w", rbErr))
		}
		return applyErr
	}
	if v6 != "" {
		if _, err := r.Runner.Run(ctx, v6, "ip", "-6", "-batch", "-"); err != nil {
			applyErr := fmt.Errorf("routes: apply ipv6: %w", err)
			rbCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), rollbackTimeout)
			rbErr := r.remove(rbCtx, c)
			cancel()
			if rbErr != nil {
				return errors.Join(applyErr, fmt.Errorf("routes: rollback: %w", rbErr))
			}
			return applyErr
		}
	}
	return nil
}

// Remove deletes the rules and the table; missing pieces are not an error.
func (r Routes) Remove(ctx context.Context, cfg Config) error {
	c, err := cfg.normalize()
	if err != nil {
		return err
	}
	return r.remove(ctx, c)
}

func (r Routes) remove(ctx context.Context, c Config) error {
	return errors.Join(
		r.removeFamily(ctx, c, "-4"),
		r.removeFamily(ctx, c, "-6"),
	)
}

func (r Routes) removeFamily(ctx context.Context, c Config, family string) error {
	s := renderRemove(c)
	// -force: keep going past "No such file or directory" for absent parts.
	_, err := r.Runner.Run(ctx, s, "ip", family, "-force", "-batch", "-")
	if err == nil || isBenignRemoveError(err) {
		return nil
	}
	return fmt.Errorf("routes: remove %s: %w", strings.TrimPrefix(family, "-"), err)
}

// isBenignRemoveError reports whether an `ip -force -batch -` failure only
// reflects rules or a table that were already absent.
func isBenignRemoveError(err error) bool {
	var ee *sysexec.ExitError
	if !errors.As(err, &ee) {
		return false
	}
	sawAbsent := false
	for _, line := range strings.Split(ee.Stderr, "\n") {
		l := strings.TrimSpace(strings.ToLower(line))
		if l == "" {
			continue
		}
		switch {
		case strings.Contains(l, "no such file or directory"),
			strings.Contains(l, "no such process"),
			strings.Contains(l, "cannot find device"),
			strings.Contains(l, "no such device"),
			strings.Contains(l, "fib table does not exist"),
			strings.Contains(l, "rule does not exist"),
			strings.Contains(l, "nothing to flush"),
			strings.Contains(l, "device ") && strings.Contains(l, "does not exist"),
			strings.Contains(l, "table ") && strings.Contains(l, "does not exist"):
			sawAbsent = true
		case strings.Contains(l, "command failed"),
			strings.Contains(l, "dump terminated"):
		default:
			return false
		}
	}
	return sawAbsent
}

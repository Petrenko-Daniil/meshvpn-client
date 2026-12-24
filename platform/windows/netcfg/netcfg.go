// Package netcfg changes the Windows IP configuration that `meshvpn up`
// needs besides the kill switch: routes and the TUN's DNS server. Commands
// are netsh/ipconfig invocations through sysexec.Runner, so the rendering
// is unit-tested on any OS. Every change is made with store=active: it
// lives until the next reboot at most, and routes on the TUN vanish with
// the adapter.
//
// The adapter inspector (Interfaces) is windows-only.
package netcfg

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"strings"

	"meshvpn.local/client/platform"
	"meshvpn.local/client/platform/linux/sysexec"
)

// Route is one IPv4 route.
type Route struct {
	Prefix  netip.Prefix `json:"prefix"`
	IfIndex int          `json:"if_index"`
	// NextHop is the gateway; the zero address (0.0.0.0) is on-link.
	NextHop netip.Addr `json:"next_hop"`
}

func (r Route) String() string {
	return fmt.Sprintf("%s via %s if %d", r.Prefix, r.NextHop, r.IfIndex)
}

func (r Route) validate() error {
	if !r.Prefix.IsValid() || !r.Prefix.Addr().Is4() || r.IfIndex <= 0 || !r.NextHop.Is4() {
		return fmt.Errorf("netcfg: invalid IPv4 route %v", r)
	}
	return nil
}

func (r Route) args(verb string) []string {
	a := []string{"interface", "ipv4", verb, "route",
		"prefix=" + r.Prefix.Masked().String(),
		"interface=" + strconv.Itoa(r.IfIndex),
		"nexthop=" + r.NextHop.String()}
	if verb == "add" {
		a = append(a, "metric=0")
	}
	return append(a, "store=active")
}

// AddRoute installs r, replacing a leftover identical route (after a
// crash) instead of failing on it.
func AddRoute(ctx context.Context, run sysexec.Runner, r Route) error {
	if err := r.validate(); err != nil {
		return err
	}
	_, _ = run.Run(ctx, "", "netsh", r.args("delete")...)
	_, err := run.Run(ctx, "", "netsh", r.args("add")...)
	return err
}

// DeleteRoute removes r; an absent route (or adapter) is not an error.
// On Windows with the real sysexec.Exec runner, it uses the locale-independent
// IP Helper API (GetIpForwardEntry2 + DeleteIpForwardEntry2). For injected
// runners, it invokes netsh and falls back to checkRouteAbsent when netsh
// prints an unrecognized localized message.
func DeleteRoute(ctx context.Context, run sysexec.Runner, r Route) error {
	if err := r.validate(); err != nil {
		return err
	}
	if isExecRunner(run) {
		return deleteRouteNative(ctx, r)
	}
	out, err := run.Run(ctx, "", "netsh", r.args("delete")...)
	if err != nil {
		if notFound(out, err) {
			return nil
		}
		if checkRouteAbsent != nil {
			if absent, chkErr := checkRouteAbsent(r); chkErr == nil && absent {
				return nil
			}
		}
	}
	return err
}

// checkRouteAbsent verifies whether r is absent via OS APIs when netsh output
// cannot be parsed (e.g., OEM codepage on localized Windows). On Windows it
// defaults to the IP Helper probe; tests replace it with SetRouteAbsentProbe.
var checkRouteAbsent func(Route) (bool, error)

// SetRouteAbsentProbe replaces the OS query used when netsh output cannot be
// parsed and returns a function that restores the previous probe. Tests with
// injected runners call it so they never query the host routing table; the
// production default (set per platform) is left untouched by callers.
func SetRouteAbsentProbe(probe func(Route) (bool, error)) (restore func()) {
	prev := checkRouteAbsent
	checkRouteAbsent = probe
	return func() { checkRouteAbsent = prev }
}

// notFound recognises netsh's "Element not found." and "The system cannot
// find the file specified." messages in English, Russian, and Ukrainian UIs,
// which netsh may print to stdout or stderr. On Windows with sysexec.Exec,
// DeleteRoute bypasses netsh text parsing entirely via the IP Helper API.
func notFound(stdout string, err error) bool {
	var ee *sysexec.ExitError
	if !errors.As(err, &ee) {
		return false
	}
	s := strings.ToLower(stdout + " " + ee.Stderr)
	for _, needle := range []string{
		"not found",
		"cannot find",
		"не найден",
		"не удается найти",
		"не удаётся найти",
		"не знайдено",
		"не вдається знайти",
	} {
		if strings.Contains(s, needle) {
			return true
		}
	}
	return false
}

// SetDNS makes addr the only DNS server of the interface (no dynamic DNS
// registration, no reachability check: the resolver answers only through
// the tunnel).
func SetDNS(ctx context.Context, run sysexec.Runner, ifIndex int, addr netip.Addr) error {
	if !addr.Is4() || addr.IsUnspecified() || ifIndex <= 0 {
		return fmt.Errorf("netcfg: invalid DNS %v on interface %d", addr, ifIndex)
	}
	_, err := run.Run(ctx, "", "netsh", "interface", "ipv4", "set", "dnsservers",
		"name="+strconv.Itoa(ifIndex), "source=static", "address="+addr.String(), "register=none", "validate=no")
	return err
}

// ClearDNS removes the static DNS servers of the interface.
func ClearDNS(ctx context.Context, run sysexec.Runner, ifIndex int) error {
	if ifIndex <= 0 {
		return fmt.Errorf("netcfg: invalid interface %d", ifIndex)
	}
	_, err := run.Run(ctx, "", "netsh", "interface", "ipv4", "set", "dnsservers",
		"name="+strconv.Itoa(ifIndex), "source=static", "address=none", "register=none", "validate=no")
	return err
}

// SetMetric sets the interface metric. The TUN gets the lowest one, so
// that the DNS client prefers its resolver and its routes win ties.
func SetMetric(ctx context.Context, run sysexec.Runner, ifIndex, metric int) error {
	if ifIndex <= 0 || metric < 0 {
		return fmt.Errorf("netcfg: invalid metric %d on interface %d", metric, ifIndex)
	}
	_, err := run.Run(ctx, "", "netsh", "interface", "ipv4", "set", "interface",
		"interface="+strconv.Itoa(ifIndex), "metric="+strconv.Itoa(metric), "store=active")
	return err
}

// FlushDNS drops the DNS client cache (answers obtained outside the tunnel
// before `up`, or through it after `down`).
func FlushDNS(ctx context.Context, run sysexec.Runner) error {
	_, err := run.Run(ctx, "", "ipconfig", "/flushdns")
	return err
}

// Interface is one network adapter.
type Interface struct {
	Name     string // friendly name (the wintun adapter name for the TUN)
	Index    int    // IPv4 interface index
	LUID     uint64
	Up       bool
	Loopback bool
	Gateway  netip.Addr     // first IPv4 gateway, if any
	Metric   uint32         // IPv4 interface metric
	Prefixes []netip.Prefix // unicast IP prefixes assigned to the adapter
}

// DefaultGateway picks the IPv4 default gateway the host uses outside the
// TUN: the operational adapter with an IPv4 gateway and the lowest metric,
// ignoring loopback adapters and the adapter named tun.
func DefaultGateway(ifs []Interface, tun string) (Interface, error) {
	var best Interface
	found := false
	for _, i := range ifs {
		if strings.EqualFold(i.Name, tun) || i.Loopback || !i.Up ||
			!i.Gateway.Is4() || i.Gateway.IsUnspecified() || i.Gateway.IsLoopback() || i.Index <= 0 {
			continue
		}
		if !found || i.Metric < best.Metric {
			best, found = i, true
		}
	}
	if !found {
		return Interface{}, errors.New("netcfg: no IPv4 default gateway outside the TUN")
	}
	return best, nil
}

// LocalLAN returns the masked private and link-local prefixes of all
// operational non-loopback adapters outside tun, sorted and deduplicated.
func LocalLAN(ifs []Interface, tun string) []netip.Prefix {
	var addrs []netip.Prefix
	for _, i := range ifs {
		if i.Loopback || !i.Up || (tun != "" && strings.EqualFold(i.Name, tun)) {
			continue
		}
		addrs = append(addrs, i.Prefixes...)
	}
	return platform.LocalLAN(addrs)
}

// CurrentGateway returns the active IPv4 default gateway outside tun as a
// platform.Gateway (Present is false when none is available).
func CurrentGateway(ifs []Interface, tun string) platform.Gateway {
	gw, err := DefaultGateway(ifs, tun)
	if err != nil {
		return platform.Gateway{}
	}
	return platform.Gateway{
		IfIndex: gw.Index,
		Iface:   gw.Name,
		NextHop: gw.Gateway,
		Metric:  gw.Metric,
		Present: true,
	}
}

// Find returns the adapter with the given friendly name (case-insensitive).
func Find(ifs []Interface, name string) (Interface, error) {
	for _, i := range ifs {
		if strings.EqualFold(i.Name, name) {
			return i, nil
		}
	}
	return Interface{}, fmt.Errorf("netcfg: adapter %q not found", name)
}

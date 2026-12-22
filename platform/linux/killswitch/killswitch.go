//go:build linux && !android

// Package killswitch renders and installs the client's nftables kill switch
// (docs/CLIENT.md §11.1).
//
// The kill switch is one table in the kernel. It is installed before the
// client makes any network action, it is replaced as a whole in a single
// `nft -f` transaction, and it is NOT removed when the process dies: a crash
// or SIGKILL leaves the network closed (fail-closed). Only an explicit
// Remove (`meshvpn down`, a clean service stop) opens it again. A restarted
// agent re-adopts the table by calling Apply, which replaces it atomically
// without a window in which traffic could pass.
//
// Egress (output and forward) is dropped except:
//   - loopback;
//   - the TUN interface (all user traffic and DNS go there);
//   - packets carrying the engine's fwmark to an entry endpoint
//     (address . protocol . port); the set is swapped atomically by Update
//     before the engine dials a new entry;
//   - DHCPv4/DHCPv6 and IPv6 neighbour discovery, to keep the link up;
//   - the LAN allow-list, if the policy enables it;
//   - with AllowInboundReplies, replies to new inbound connections from
//     the LAN allow-list (and from explicit InboundPorts, pure TCP SYN
//     only). An input chain tags those new flows with a conntrack mark,
//     and output accepts only replies carrying that mark (after the DNS
//     and IPv6 blocks), so mid-stream pickups, expired UDP flows, non-LAN
//     peers, and IPv6 under IPv6Block cannot bypass the kill switch.
//
// With DNSRedirect, DNS (port 53) that the host sends anywhere but loopback
// is rewritten (DNAT) to that address inside the TUN, where the engine
// answers it through the tunnel; resolv.conf is never touched. After a
// crash the redirect stays and the redirected queries are dropped.
//
// With DirectMark (geo-split, docs/CLIENT.md §11.6), IPv4 packets carrying
// that second fwmark leave to any address: the engine sets it only on its
// direct outbound, and setting SO_MARK needs CAP_NET_ADMIN, so no ordinary
// process can use the exemption. Direct DNS is limited to port 53 of
// DirectDNS (the domestic resolver); 853 and every other resolver stay
// blocked, and direct IPv6 falls under the IPv6 policy like the rest.
//
// With MonitorMark (opt-in, off by default), packets carrying that third
// fwmark leave unrestricted: any address, any port, DNS and IPv6 included,
// and they are never redirected into the TUN. It exists for a separate
// measurement service that probes the paths directly while the tunnel is
// up; like DirectMark it needs CAP_NET_ADMIN to set, so an ordinary
// process cannot claim it. It must differ from Mark and DirectMark.
//
// DNS (port 53 and 853) to anything but the TUN is dropped even when the LAN
// is allowed. With IPv6Block, all IPv6 except ND, DHCPv6 and marked packets
// to IPv6 endpoints is dropped, including IPv6 into the TUN.
package killswitch

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"time"

	"meshvpn.local/client/platform"
	"meshvpn.local/client/platform/linux/sysexec"
)

// DefaultTable is the name of the nft table (family inet) the agent owns.
const DefaultTable = "meshvpn_client"

// inboundCTMark tags conntrack entries created by allowed inbound connections
// (new pure-SYN TCP or UDP from the LAN allow-list, or pure-SYN TCP to
// InboundPorts) so output accepts replies only for those flows.
const inboundCTMark = 0x4d59

// Counter names exposed by the rendered table.
const (
	CounterLeaked      = "leaked"         // final drop: anything not allowed
	CounterDNSBlocked  = "dns_blocked"    // DNS outside the tunnel
	CounterIPv6Blocked = "ipv6_blocked"   // IPv6 under IPv6Block
	CounterGeoDirect   = "geo_direct"     // allowed direct (geo-split) packets
	CounterMonitor     = "monitor_bypass" // allowed measurement-service packets ("monitor" is an nft keyword)
)

// Proto is the transport protocol of an entry endpoint.
type Proto string

// Supported protocols.
const (
	TCP Proto = "tcp"
	UDP Proto = "udp"
)

// Endpoint is one entry the engine's outer sockets may reach.
type Endpoint struct {
	Addr  netip.Addr
	Port  uint16
	Proto Proto
}

func (e Endpoint) String() string {
	return fmt.Sprintf("%s/%s", netip.AddrPortFrom(e.Addr, e.Port), e.Proto)
}

// IPv6Mode is the IPv6 policy: tunnel it or block it (docs/CLIENT.md §11.3).
type IPv6Mode int

const (
	// IPv6Block drops IPv6 egress except ND, DHCPv6 and the engine's marked
	// packets to IPv6 endpoints. It is the zero value: the safe default.
	IPv6Block IPv6Mode = iota
	// IPv6Tunnel lets IPv6 into the TUN; use it only if the paths carry IPv6.
	IPv6Tunnel
)

// IPv6ModeFor returns the policy for paths that can or cannot carry IPv6.
func IPv6ModeFor(pathsCarryIPv6 bool) IPv6Mode {
	if pathsCarryIPv6 {
		return IPv6Tunnel
	}
	return IPv6Block
}

// DefaultLAN is used when AllowLAN is set and LAN is empty.
var DefaultLAN = slices.Clone(platform.DefaultLAN)

// Config describes the kill switch.
type Config struct {
	// Table is the nft table name (family inet); empty means DefaultTable.
	Table string
	// TUN is the name of the tunnel interface. Required.
	TUN string
	// Mark is the fwmark the engine sets (SO_MARK) on its outer sockets.
	// Only packets with this mark may reach Endpoints. Zero disables the
	// mark check (any socket may reach the endpoints; weaker).
	Mark uint32
	// Endpoints are the entry endpoints allowed outside the TUN.
	Endpoints []Endpoint
	// AllowLAN lets traffic to LAN prefixes pass outside the TUN (not DNS).
	AllowLAN bool
	// LAN overrides DefaultLAN when AllowLAN is set.
	LAN []netip.Prefix
	// DynamicLAN keeps lan4/lan6 sets (and their rules) empty instead of
	// falling back to DefaultLAN when AllowLAN is true and LAN is empty,
	// so UpdateLAN can populate them later (e.g. after boot DHCP).
	DynamicLAN bool
	// IPv6 is the IPv6 policy.
	IPv6 IPv6Mode
	// AllowInboundReplies accepts replies to new inbound connections from
	// the LAN allow-list (and from InboundPorts, if set). Non-LAN peers
	// and IPv6 under IPv6Block are not marked or accepted by default.
	AllowInboundReplies bool
	// InboundPorts optionally lists TCP ports that may receive new inbound
	// connections (pure TCP SYN only) from outside the LAN allow-list when
	// AllowInboundReplies is true (e.g. 22 for SSH). Ports 0, 53, and 853
	// are rejected.
	InboundPorts []uint16
	// DNSRedirect, if valid, is an IPv4 address inside the TUN that all
	// port-53 DNS of this host (except to loopback and from marked sockets)
	// is redirected to.
	DNSRedirect netip.Addr
	// DirectMark, if non-zero, is the fwmark of the engine's direct
	// (geo-split) sockets: such IPv4 packets may leave to any address
	// except DNS. It must differ from Mark.
	DirectMark uint32
	// DirectDNS, if valid, is the one IPv4 resolver that direct sockets
	// may query (port 53). Requires DirectMark.
	DirectDNS netip.Addr
	// MonitorMark, if non-zero, is the fwmark of an external measurement
	// service's sockets: such packets bypass the kill switch entirely
	// (any address, DNS and IPv6 included) and are never DNS-redirected.
	// Zero (the default) adds no rule. It must differ from Mark and
	// DirectMark.
	MonitorMark uint32
}

var (
	tableRe = regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9_]{0,31}$`)
	ifaceRe = regexp.MustCompile(`^[a-zA-Z0-9_.-]{1,15}$`)
)

// Validate checks the config and returns the normalised copy that Render uses.
func (c Config) normalize() (Config, error) {
	if c.Table == "" {
		c.Table = DefaultTable
	}
	if !tableRe.MatchString(c.Table) {
		return c, fmt.Errorf("killswitch: invalid table name %q", c.Table)
	}
	if !ifaceRe.MatchString(c.TUN) {
		return c, fmt.Errorf("killswitch: invalid TUN interface name %q", c.TUN)
	}
	eps, err := normalizeEndpoints(c.Endpoints)
	if err != nil {
		return c, err
	}
	c.Endpoints = eps
	if c.AllowLAN {
		lan := c.LAN
		if len(lan) == 0 && !c.DynamicLAN {
			lan = DefaultLAN
		}
		norm, err := normalizeLAN(lan)
		if err != nil {
			return c, err
		}
		c.LAN = norm
	} else {
		c.LAN = nil
	}
	ports, err := normalizeInboundPorts(c.InboundPorts)
	if err != nil {
		return c, err
	}
	c.InboundPorts = ports
	if c.DNSRedirect.IsValid() && (!c.DNSRedirect.Is4() || c.DNSRedirect.IsUnspecified()) {
		return c, fmt.Errorf("killswitch: DNS redirect %v must be a unicast IPv4 address", c.DNSRedirect)
	}
	if c.DirectMark != 0 && c.DirectMark == c.Mark {
		return c, fmt.Errorf("killswitch: direct mark 0x%x equals the entry mark", c.DirectMark)
	}
	if c.MonitorMark != 0 && (c.MonitorMark == c.Mark || c.MonitorMark == c.DirectMark) {
		return c, fmt.Errorf("killswitch: monitor mark 0x%x equals the entry or direct mark", c.MonitorMark)
	}
	if c.DirectDNS.IsValid() && (c.DirectMark == 0 || !c.DirectDNS.Is4() || c.DirectDNS.IsUnspecified()) {
		return c, fmt.Errorf("killswitch: direct DNS %v needs a direct mark and a unicast IPv4 address", c.DirectDNS)
	}
	if c.IPv6 != IPv6Block && c.IPv6 != IPv6Tunnel {
		return c, fmt.Errorf("killswitch: invalid IPv6 mode %d", c.IPv6)
	}
	return c, nil
}

func normalizeLAN(in []netip.Prefix) ([]netip.Prefix, error) {
	if len(in) == 0 {
		return nil, nil
	}
	norm := make([]netip.Prefix, 0, len(in))
	for _, p := range in {
		if !p.IsValid() {
			return nil, fmt.Errorf("killswitch: invalid LAN prefix %v", p)
		}
		norm = append(norm, p.Masked())
	}
	slices.SortFunc(norm, func(a, b netip.Prefix) int {
		if r := a.Addr().Compare(b.Addr()); r != 0 {
			return r
		}
		return a.Bits() - b.Bits()
	})
	// Drop duplicates and prefixes already covered by a broader prefix so
	// nftables interval sets never fail with an overlap error.
	out := make([]netip.Prefix, 0, len(norm))
	for _, p := range norm {
		if len(out) > 0 && out[len(out)-1].Bits() <= p.Bits() && out[len(out)-1].Contains(p.Addr()) {
			continue
		}
		out = append(out, p)
	}
	return out, nil
}

func normalizeInboundPorts(in []uint16) ([]uint16, error) {
	if len(in) == 0 {
		return nil, nil
	}
	out := make([]uint16, 0, len(in))
	for _, p := range in {
		if p == 0 || p == 53 || p == 853 {
			return nil, fmt.Errorf("killswitch: invalid inbound port %d", p)
		}
		out = append(out, p)
	}
	slices.Sort(out)
	return slices.Compact(out), nil
}

func normalizeEndpoints(in []Endpoint) ([]Endpoint, error) {
	out := make([]Endpoint, 0, len(in))
	for _, e := range in {
		if !e.Addr.IsValid() || e.Addr.IsUnspecified() {
			return nil, fmt.Errorf("killswitch: invalid endpoint address in %v", e)
		}
		if e.Port == 0 {
			return nil, fmt.Errorf("killswitch: endpoint %v has port 0", e)
		}
		if e.Proto != TCP && e.Proto != UDP {
			return nil, fmt.Errorf("killswitch: endpoint %v has unsupported protocol", e)
		}
		e.Addr = e.Addr.Unmap().WithZone("")
		out = append(out, e)
	}
	slices.SortFunc(out, func(a, b Endpoint) int {
		if r := a.Addr.Compare(b.Addr); r != 0 {
			return r
		}
		if r := strings.Compare(string(a.Proto), string(b.Proto)); r != 0 {
			return r
		}
		return int(a.Port) - int(b.Port)
	})
	return slices.Compact(out), nil
}

// RenderBoot returns a fail-closed nft script for early boot (before the
// network comes up and before `meshvpn up` finishes verifying the bundle).
// It contains no entry endpoints and no LAN allow-list: only loopback,
// DHCPv4/DHCPv6, and IPv6 neighbour discovery pass until `meshvpn up`
// atomically replaces the table.
func RenderBoot(cfg Config) (string, error) {
	return Render(Config{
		Table: cfg.Table,
		TUN:   cfg.TUN,
		IPv6:  IPv6Block,
	})
}

// Render returns the nft script that atomically creates or replaces the
// table. It is pure: the same config always renders the same text.
func Render(cfg Config) (string, error) {
	c, err := cfg.normalize()
	if err != nil {
		return "", err
	}
	var b strings.Builder
	w := func(format string, a ...any) { fmt.Fprintf(&b, format+"\n", a...) }

	// "add + delete + define" in one transaction: replaces an existing
	// table (a re-adopted one after a crash) with no window, and works when
	// the table does not exist yet.
	w("table inet %s", c.Table)
	w("delete table inet %s", c.Table)
	w("table inet %s {", c.Table)
	w("\tcounter %s {}", CounterLeaked)
	w("\tcounter %s {}", CounterDNSBlocked)
	w("\tcounter %s {}", CounterIPv6Blocked)
	if c.DirectMark != 0 {
		w("\tcounter %s {}", CounterGeoDirect)
	}
	if c.MonitorMark != 0 {
		w("\tcounter %s {}", CounterMonitor)
	}
	w("")
	inboundActive := c.AllowInboundReplies && (c.AllowLAN || len(c.InboundPorts) > 0)
	v4, v6 := splitEndpoints(c.Endpoints)
	writeSet(w, "endpoints4", "ipv4_addr . inet_proto . inet_service", "", endpointElems(v4))
	writeSet(w, "endpoints6", "ipv6_addr . inet_proto . inet_service", "", endpointElems(v6))
	if c.AllowLAN {
		l4, l6 := splitPrefixes(c.LAN)
		writeSet(w, "lan4", "ipv4_addr", "interval", l4)
		writeSet(w, "lan6", "ipv6_addr", "interval", l6)
	}
	if inboundActive && len(c.InboundPorts) > 0 {
		elems := make([]string, len(c.InboundPorts))
		for i, p := range c.InboundPorts {
			elems[i] = fmt.Sprintf("%d", p)
		}
		writeSet(w, "inbound_ports", "inet_service", "", elems)
	}

	markMatch := ""
	if c.Mark != 0 {
		markMatch = fmt.Sprintf("meta mark 0x%08x ", c.Mark)
	}
	tun := quote(c.TUN)

	w("\tchain output {")
	w("\t\ttype filter hook output priority filter; policy drop;")
	w("\t\toifname \"lo\" accept")
	if c.MonitorMark != 0 {
		// Before every drop, the DNS and IPv6 blocks included.
		w("\t\tmeta mark 0x%08x counter name %q accept", c.MonitorMark, CounterMonitor)
	}
	w("\t\t%sip daddr . meta l4proto . th dport @endpoints4 accept", markMatch)
	w("\t\t%sip6 daddr . meta l4proto . th dport @endpoints6 accept", markMatch)
	if c.DirectMark != 0 {
		dm := fmt.Sprintf("meta mark 0x%08x", c.DirectMark)
		if c.DirectDNS.IsValid() {
			w("\t\t%s meta l4proto { tcp, udp } th dport 853 counter name %q drop", dm, CounterDNSBlocked)
			w("\t\t%s meta l4proto { tcp, udp } th dport 53 ip daddr != %s counter name %q drop", dm, c.DirectDNS, CounterDNSBlocked)
		} else {
			w("\t\t%s meta l4proto { tcp, udp } th dport { 53, 853 } counter name %q drop", dm, CounterDNSBlocked)
		}
		w("\t\t%s meta nfproto ipv4 counter name %q accept", dm, CounterGeoDirect)
	}
	writeLinkKeepalive(w)
	if c.IPv6 == IPv6Block {
		w("\t\tmeta nfproto ipv6 counter name %q drop", CounterIPv6Blocked)
	}
	w("\t\toifname %s accept", tun)
	if c.DNSRedirect.IsValid() {
		// The output hook still sees the interface chosen before the
		// DNAT; the postrouting guard below checks the real one.
		w("\t\tct status dnat ip daddr %s meta l4proto { tcp, udp } th dport 53 accept", c.DNSRedirect)
	}
	w("\t\tmeta l4proto { tcp, udp } th dport { 53, 853 } counter name %q drop", CounterDNSBlocked)
	if inboundActive {
		ctMatch := fmt.Sprintf("ct direction reply ct state established,related ct mark & 0x%08x == 0x%08x", inboundCTMark, inboundCTMark)
		if len(c.InboundPorts) > 0 {
			w("\t\t%s accept", ctMatch)
		} else {
			w("\t\t%s ip daddr @lan4 accept", ctMatch)
			if c.IPv6 == IPv6Tunnel {
				w("\t\t%s ip6 daddr @lan6 accept", ctMatch)
			}
		}
	}
	if c.AllowLAN {
		w("\t\tip daddr @lan4 accept")
		w("\t\tip6 daddr @lan6 accept")
	}
	w("\t\tcounter name %q drop", CounterLeaked)
	w("\t}")
	w("")
	// Forwarded traffic (containers, VMs, hotspot clients) must not bypass
	// the tunnel either.
	w("\tchain forward {")
	w("\t\ttype filter hook forward priority filter; policy drop;")
	if c.IPv6 == IPv6Block {
		w("\t\tmeta nfproto ipv6 counter name %q drop", CounterIPv6Blocked)
	}
	w("\t\toifname %s accept", tun)
	w("\t\tiifname %s ct state established,related accept", tun)
	w("\t\tmeta l4proto { tcp, udp } th dport { 53, 853 } counter name %q drop", CounterDNSBlocked)
	if c.AllowLAN {
		w("\t\tip daddr @lan4 accept")
		w("\t\tip6 daddr @lan6 accept")
	}
	w("\t\tcounter name %q drop", CounterLeaked)
	w("\t}")
	if c.DNSRedirect.IsValid() {
		// nat output runs before the filter: a redirected query is
		// routed again and leaves by the TUN.
		w("")
		w("\tchain dns_redirect {")
		w("\t\ttype nat hook output priority dstnat; policy accept;")
		w("\t\toifname \"lo\" accept")
		if c.Mark != 0 {
			w("\t\tmeta mark 0x%08x accept", c.Mark)
		}
		if c.DirectMark != 0 {
			w("\t\tmeta mark 0x%08x accept", c.DirectMark)
		}
		if c.MonitorMark != 0 {
			w("\t\tmeta mark 0x%08x accept", c.MonitorMark)
		}
		w("\t\tip daddr != %s meta l4proto { tcp, udp } th dport 53 dnat ip to %s", c.DNSRedirect, c.DNSRedirect)
		w("\t}")
		w("")
		// A redirected query may leave only by the TUN: without it (the
		// process died) the route falls back to the physical link.
		w("\tchain dns_guard {")
		w("\t\ttype filter hook postrouting priority filter; policy accept;")
		w("\t\tip daddr %s oifname != %s counter name %q drop", c.DNSRedirect, tun, CounterDNSBlocked)
		w("\t}")
	}
	if inboundActive {
		w("")
		// Tag only genuinely new inbound flows from the LAN allow-list
		// (pure TCP SYN or UDP) and explicit InboundPorts (pure TCP SYN)
		// so mid-stream pickups (nf_conntrack_tcp_loose=1), expired UDP
		// flows, non-LAN peers, and IPv6 under IPv6Block are never marked.
		w("\tchain input {")
		w("\t\ttype filter hook input priority filter; policy accept;")
		w("\t\tiifname \"lo\" accept")
		w("\t\tiifname %s accept", tun)
		w("\t\tmeta l4proto { tcp, udp } th dport { 53, 853 } accept")
		markStmt := fmt.Sprintf("ct mark set ct mark | 0x%08x", inboundCTMark)
		if c.AllowLAN {
			w("\t\tip saddr @lan4 ct state new tcp flags & (fin|syn|rst|ack) == syn %s", markStmt)
			w("\t\tip saddr @lan4 ct state new meta l4proto udp %s", markStmt)
			if c.IPv6 == IPv6Tunnel {
				w("\t\tip6 saddr @lan6 ct state new tcp flags & (fin|syn|rst|ack) == syn %s", markStmt)
				w("\t\tip6 saddr @lan6 ct state new meta l4proto udp %s", markStmt)
			}
		}
		if len(c.InboundPorts) > 0 {
			w("\t\tmeta nfproto ipv4 tcp dport @inbound_ports ct state new tcp flags & (fin|syn|rst|ack) == syn %s", markStmt)
			if c.IPv6 == IPv6Tunnel {
				w("\t\tmeta nfproto ipv6 tcp dport @inbound_ports ct state new tcp flags & (fin|syn|rst|ack) == syn %s", markStmt)
			}
		}
		w("\t}")
	}
	w("}")
	return b.String(), nil
}

// writeLinkKeepalive allows what the link itself needs: DHCPv4, DHCPv6 and
// IPv6 neighbour discovery (hop limit 255 means it never leaves the link).
func writeLinkKeepalive(w func(string, ...any)) {
	w("\t\tudp sport 68 udp dport 67 accept")
	w("\t\tip6 daddr ff02::1:2 udp sport 546 udp dport 547 accept")
	w("\t\ticmpv6 type { nd-router-solicit, nd-neighbor-solicit, nd-neighbor-advert } ip6 hoplimit 255 accept")
	w("\t\tip6 daddr ff02::/16 icmpv6 type mld2-listener-report accept")
}

func writeSet(w func(string, ...any), name, typ, flags string, elems []string) {
	w("\tset %s {", name)
	w("\t\ttype %s", typ)
	if flags != "" {
		w("\t\tflags %s", flags)
	}
	if len(elems) > 0 {
		w("\t\telements = { %s }", strings.Join(elems, ", "))
	}
	w("\t}")
	w("")
}

func splitEndpoints(eps []Endpoint) (v4, v6 []Endpoint) {
	for _, e := range eps {
		if e.Addr.Is4() {
			v4 = append(v4, e)
		} else {
			v6 = append(v6, e)
		}
	}
	return v4, v6
}

func endpointElems(eps []Endpoint) []string {
	out := make([]string, len(eps))
	for i, e := range eps {
		out[i] = fmt.Sprintf("%s . %s . %d", e.Addr, e.Proto, e.Port)
	}
	return out
}

func splitPrefixes(ps []netip.Prefix) (v4, v6 []string) {
	for _, p := range ps {
		if p.Addr().Is4() {
			v4 = append(v4, p.String())
		} else {
			v6 = append(v6, p.String())
		}
	}
	return v4, v6
}

func quote(s string) string { return `"` + s + `"` }

// RenderUpdate returns the nft script that atomically swaps the endpoint
// sets of an installed table.
func RenderUpdate(table string, endpoints []Endpoint) (string, error) {
	if table == "" {
		table = DefaultTable
	}
	if !tableRe.MatchString(table) {
		return "", fmt.Errorf("killswitch: invalid table name %q", table)
	}
	eps, err := normalizeEndpoints(endpoints)
	if err != nil {
		return "", err
	}
	v4, v6 := splitEndpoints(eps)
	var b strings.Builder
	for _, s := range []struct {
		name  string
		elems []string
	}{{"endpoints4", endpointElems(v4)}, {"endpoints6", endpointElems(v6)}} {
		fmt.Fprintf(&b, "flush set inet %s %s\n", table, s.name)
		if len(s.elems) > 0 {
			fmt.Fprintf(&b, "add element inet %s %s { %s }\n", table, s.name, strings.Join(s.elems, ", "))
		}
	}
	return b.String(), nil
}

// RenderUpdateLAN returns the nft script that atomically swaps the lan4 and
// lan6 sets of an installed table without touching endpoints or other rules.
func RenderUpdateLAN(table string, lan []netip.Prefix) (string, error) {
	if table == "" {
		table = DefaultTable
	}
	if !tableRe.MatchString(table) {
		return "", fmt.Errorf("killswitch: invalid table name %q", table)
	}
	norm, err := normalizeLAN(lan)
	if err != nil {
		return "", err
	}
	l4, l6 := splitPrefixes(norm)
	var b strings.Builder
	for _, s := range []struct {
		name  string
		elems []string
	}{{"lan4", l4}, {"lan6", l6}} {
		fmt.Fprintf(&b, "flush set inet %s %s\n", table, s.name)
		if len(s.elems) > 0 {
			fmt.Fprintf(&b, "add element inet %s %s { %s }\n", table, s.name, strings.Join(s.elems, ", "))
		}
	}
	return b.String(), nil
}

// KillSwitch installs and maintains the table through a Runner.
type KillSwitch struct {
	Runner sysexec.Runner
	// NFT is the nft binary; empty means "nft" from PATH.
	NFT string
	// CheckInterval controls integrity checks started by Watch. Zero uses
	// the default interval.
	CheckInterval time.Duration
}

const defaultCheckInterval = 2 * time.Second

// Watch periodically verifies that the owned table is intact and calls
// reapply when another process removed or flushed it. reapply must build the
// configuration in force at that moment: the LAN allow-list changes during a
// session. The returned function stops the watcher and waits for it to exit;
// it must not be called while holding a lock that reapply takes.
func (k KillSwitch) Watch(ctx context.Context, table string, reapply func(context.Context) error) func() {
	if k.CheckInterval <= 0 {
		k.CheckInterval = defaultCheckInterval
	}
	watchCtx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		ticker := time.NewTicker(k.CheckInterval)
		defer ticker.Stop()
		for {
			select {
			case <-watchCtx.Done():
				return
			case <-ticker.C:
				ok, err := k.Healthy(watchCtx, table)
				if err != nil {
					slog.Warn("killswitch: table integrity check failed", "error", err)
					continue
				}
				if ok {
					continue
				}
				slog.Warn("killswitch: owned nftables table is missing or flushed; re-applying", "table", table)
				if err := reapply(watchCtx); err != nil {
					slog.Warn("killswitch: re-apply failed", "error", err)
				}
			}
		}
	}()
	return func() { cancel(); <-done }
}

// Healthy reports whether the owned table exists and both the output and the
// forward chain still end in the leak drop rule.
// It only lists the named table and never inspects or changes other tables.
func (k KillSwitch) Healthy(ctx context.Context, table string) (bool, error) {
	if table == "" {
		table = DefaultTable
	}
	if !tableRe.MatchString(table) {
		return false, fmt.Errorf("killswitch: invalid table name %q", table)
	}
	out, err := k.Runner.Run(ctx, "", k.nft(), "list", "table", "inet", table)
	if err != nil {
		if isTableAbsent(err) {
			return false, nil
		}
		return false, fmt.Errorf("killswitch: list: %w", err)
	}
	return strings.Count(out, fmt.Sprintf("counter name %q drop", CounterLeaked)) >= 2, nil
}

func (k KillSwitch) nft() string {
	if k.NFT == "" {
		return "nft"
	}
	return k.NFT
}

// Apply installs the table or atomically replaces an existing one.
func (k KillSwitch) Apply(ctx context.Context, cfg Config) error {
	script, err := Render(cfg)
	if err != nil {
		return err
	}
	if _, err := k.Runner.Run(ctx, script, k.nft(), "-f", "-"); err != nil {
		return fmt.Errorf("killswitch: apply: %w", err)
	}
	return nil
}

// Update atomically replaces the allowed entry endpoints. Call it before the
// engine dials a new entry.
func (k KillSwitch) Update(ctx context.Context, table string, endpoints []Endpoint) error {
	script, err := RenderUpdate(table, endpoints)
	if err != nil {
		return err
	}
	if _, err := k.Runner.Run(ctx, script, k.nft(), "-f", "-"); err != nil {
		return fmt.Errorf("killswitch: update: %w", err)
	}
	return nil
}

// UpdateLAN atomically replaces the lan4 and lan6 sets of an installed table.
// The table must have been applied with AllowLAN (and DynamicLAN if LAN was
// initially empty).
func (k KillSwitch) UpdateLAN(ctx context.Context, table string, lan []netip.Prefix) error {
	script, err := RenderUpdateLAN(table, lan)
	if err != nil {
		return err
	}
	if _, err := k.Runner.Run(ctx, script, k.nft(), "-f", "-"); err != nil {
		return fmt.Errorf("killswitch: update lan: %w", err)
	}
	return nil
}

// Installed reports whether the table exists (e.g. left by a crashed agent).
func (k KillSwitch) Installed(ctx context.Context, table string) (bool, error) {
	if table == "" {
		table = DefaultTable
	}
	if !tableRe.MatchString(table) {
		return false, fmt.Errorf("killswitch: invalid table name %q", table)
	}
	_, err := k.Runner.Run(ctx, "", k.nft(), "list", "table", "inet", table)
	if err == nil {
		return true, nil
	}
	if isTableAbsent(err) {
		return false, nil
	}
	return false, fmt.Errorf("killswitch: list: %w", err)
}

// Remove deletes the table, opening the network. Only an explicit
// `meshvpn down` or a clean service stop may call it. Removing a table that
// does not exist is not an error.
func (k KillSwitch) Remove(ctx context.Context, table string) error {
	ok, err := k.Installed(ctx, table)
	if err != nil || !ok {
		return err
	}
	if table == "" {
		table = DefaultTable
	}
	if _, err := k.Runner.Run(ctx, "", k.nft(), "delete", "table", "inet", table); err != nil {
		if isTableAbsent(err) {
			return nil
		}
		return fmt.Errorf("killswitch: remove: %w", err)
	}
	return nil
}

// isTableAbsent reports whether an nft error means the table does not exist,
// rather than permission, netlink, or syntax failure.
func isTableAbsent(err error) bool {
	var ee *sysexec.ExitError
	if !errors.As(err, &ee) {
		return false
	}
	s := strings.ToLower(ee.Stderr)
	return strings.Contains(s, "no such file or directory") ||
		(strings.Contains(s, "table") && strings.Contains(s, "does not exist"))
}

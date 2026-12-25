// Package wfp is the Windows kill switch (docs/CLIENT.md §11.1): a set of
// Windows Filtering Platform filters in one sublayer of the client's own
// provider.
//
// Plan turns a Config into an ordered, OS-neutral list of filters; it is
// golden-tested on any OS. Firewall (windows only) installs that list.
//
// # Crash semantics
//
// The provider, the sublayer and every filter are PERSISTENT objects, not
// objects of a dynamic WFP session: they outlive the process, so a crash,
// `taskkill /F` or a failed start leaves the network closed (fail-closed),
// exactly like the nft table on Linux. Persistent objects also survive a
// reboot: the host stays closed until the service starts again and takes
// over, or until `meshvpn down` (Firewall.Remove) opens it. Apply replaces
// all filters of the provider in one WFP transaction, so a restarted agent
// takes the state over with no window in which traffic could pass.
//
// # Filters
//
// All filters live in the ALE connect and receive-accept layers (v4 and
// v6) of a sublayer with the maximum weight. Inside it, the first matching
// filter by weight decides:
//
//	15 permit MonitorApp, if set (opt-in): an external measurement
//	   service, by executable path, unrestricted (DNS and IPv6 included)
//	14 permit loopback
//	13 permit the TUN interface (by LUID, once the TUN exists); IPv6 only
//	   with IPv6Tunnel
//	12 permit the client executable to each entry endpoint (address AND
//	   port AND protocol)
//	11 block DNS (TCP/UDP port 53 and 853) anywhere else: this also
//	   defeats Smart Multi-Homed Name Resolution, which asks the DNS
//	   servers of every adapter in parallel
//	10 permit DHCPv4, DHCPv6 and IPv6 neighbour discovery (link upkeep)
//	 9 permit the LAN allow-list (IPv6 prefixes only with IPv6Tunnel)
//	 0 block everything else outbound; inbound accepts are blocked too
//	   unless InboundReplies (IPv6 inbound is always blocked under the
//	   IPv6 block)
//
// A block in this sublayer is final (hard) for lower sublayers, including
// the Windows Firewall's permits; permits here are soft, so a user's own
// block rules still apply.
package wfp

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
)

// MaxFilterWeight is the maximum explicit FWP_UINT8 filter weight allowed by
// Windows Filtering Platform (0..15).
const MaxFilterWeight = 15

// Weights of the filters inside the sublayer (higher is evaluated first).
// WFP requires FWP_UINT8 filter weights to be in 0..15; values above 15 fail
// FwpmFilterAdd0 with FWP_E_INVALID_WEIGHT.
const (
	WeightMonitor  = 15
	WeightLoopback = 14
	WeightTUN      = 13
	WeightEndpoint = 12
	WeightDNSBlock = 11
	WeightLink     = 10
	WeightLAN      = 9
	WeightBlockAll = 0
)

// Layer is a WFP filtering layer.
type Layer uint8

// The ALE layers the kill switch uses.
const (
	ConnectV4 Layer = iota
	ConnectV6
	RecvAcceptV4
	RecvAcceptV6
)

func (l Layer) String() string {
	return [...]string{"connect_v4", "connect_v6", "recv_accept_v4", "recv_accept_v6"}[l]
}

// V6 reports whether the layer carries IPv6.
func (l Layer) V6() bool { return l == ConnectV6 || l == RecvAcceptV6 }

// Action is what a matching filter does.
type Action uint8

// Filter actions.
const (
	Permit Action = iota
	Block
)

func (a Action) String() string {
	if a == Block {
		return "block"
	}
	return "permit"
}

// Field is a filter condition field.
type Field uint8

// Condition fields. Conditions on different fields are ANDed; conditions
// on the same field are ORed (WFP semantics).
const (
	FieldLoopback       Field = iota // FWPM_CONDITION_FLAGS has IS_LOOPBACK
	FieldLocalInterface              // FWPM_CONDITION_IP_LOCAL_INTERFACE (LUID)
	FieldAppID                       // FWPM_CONDITION_ALE_APP_ID (executable path)
	FieldRemoteAddr                  // FWPM_CONDITION_IP_REMOTE_ADDRESS (address or prefix)
	FieldRemotePort                  // FWPM_CONDITION_IP_REMOTE_PORT
	FieldLocalPort                   // FWPM_CONDITION_IP_LOCAL_PORT
	FieldProtocol                    // FWPM_CONDITION_IP_PROTOCOL
	FieldICMPType                    // FWPM_CONDITION_ICMP_TYPE (alias of the local port)
)

func (f Field) String() string {
	return [...]string{"loopback", "iface", "app", "remote", "rport", "lport", "proto", "icmp_type"}[f]
}

// Condition is one filter condition. Exactly one value field is used,
// chosen by Field: Prefix for FieldRemoteAddr (a full-length prefix is an
// exact address), App for FieldAppID, Num otherwise (FieldLoopback has no
// value).
type Condition struct {
	Field  Field
	Num    uint64
	Prefix netip.Prefix
	App    string
}

func (c Condition) String() string {
	switch c.Field {
	case FieldLoopback:
		return "loopback"
	case FieldRemoteAddr:
		if c.Prefix.IsSingleIP() {
			return "remote=" + c.Prefix.Addr().String()
		}
		return "remote=" + c.Prefix.String()
	case FieldAppID:
		return "app=" + c.App
	case FieldLocalInterface:
		return fmt.Sprintf("iface=%#x", c.Num)
	case FieldProtocol:
		return "proto=" + protoName(uint8(c.Num)) //nolint:gosec // protocol numbers are 8-bit by construction
	default:
		return fmt.Sprintf("%s=%d", c.Field, c.Num)
	}
}

// IP protocol numbers.
const (
	ProtoTCP    = 6
	ProtoUDP    = 17
	ProtoICMPv6 = 58
)

func protoName(p uint8) string {
	switch p {
	case ProtoTCP:
		return "tcp"
	case ProtoUDP:
		return "udp"
	case ProtoICMPv6:
		return "icmpv6"
	}
	return fmt.Sprint(p)
}

// Filter is one WFP filter.
type Filter struct {
	Name       string
	Layer      Layer
	Action     Action
	Weight     uint8
	Conditions []Condition
}

func (f Filter) String() string {
	var b strings.Builder
	fmt.Fprintf(&b, "%-14s %-6s w=%-2d", f.Layer, f.Action, f.Weight)
	for _, c := range f.Conditions {
		b.WriteString(" ")
		b.WriteString(c.String())
	}
	b.WriteString("  # ")
	b.WriteString(f.Name)
	return b.String()
}

// Render is the plan as text, one filter per line (golden tests, logs).
func Render(fs []Filter) string {
	var b strings.Builder
	for _, f := range fs {
		b.WriteString(f.String())
		b.WriteString("\n")
	}
	return b.String()
}

// Endpoint is one entry the client executable may reach outside the TUN.
type Endpoint struct {
	Addr  netip.Addr
	Port  uint16
	Proto string // "tcp" or "udp"
}

// Config describes the kill switch.
type Config struct {
	// App is the full path of the client executable (engine and agent are
	// one process). Required.
	App string
	// Endpoints are the entry endpoints App may reach outside the TUN.
	Endpoints []Endpoint
	// TUNLUID is the LUID of the TUN adapter; 0 before the engine has
	// created it (then nothing passes through the TUN yet).
	TUNLUID uint64
	// LAN is the allow-list outside the TUN (never DNS); empty means none.
	LAN []netip.Prefix
	// InboundReplies keeps connections opened from outside working (the
	// receive-accept layers are not closed).
	InboundReplies bool
	// IPv6Tunnel lets IPv6 into the TUN and to IPv6 LAN prefixes; false is
	// the IPv6 block (the safe default, docs/CLIENT.md §11.3).
	IPv6Tunnel bool
	// MonitorApp, if set, is the absolute path of an external measurement
	// service's executable. Its connections are permitted everywhere,
	// above every block of the sublayer (DNS and IPv6 included), so it can
	// probe the paths directly while the tunnel is up. Empty, the default,
	// adds no filter. It must not be App.
	MonitorApp string
}

// isAbsWindowsPath reports whether p is an absolute Windows path: a drive
// path (C:\...) or a UNC / device path (\\server\share, \\?\C:\...).
// Plan is OS-neutral, so filepath.IsAbs (host-dependent) is not used.
func isAbsWindowsPath(p string) bool {
	if len(p) >= 3 && p[1] == ':' && (p[2] == '\\' || p[2] == '/') &&
		(('a' <= p[0] && p[0] <= 'z') || ('A' <= p[0] && p[0] <= 'Z')) {
		return true
	}
	return len(p) > 2 && p[0] == '\\' && p[1] == '\\'
}

// Plan returns the filters of the config, ordered by weight and layer.
func Plan(c Config) ([]Filter, error) {
	if c.App == "" {
		return nil, errors.New("wfp: App (client executable path) is required")
	}
	if c.MonitorApp != "" {
		if !isAbsWindowsPath(c.MonitorApp) {
			return nil, fmt.Errorf("wfp: MonitorApp %q must be an absolute path", c.MonitorApp)
		}
		if strings.EqualFold(c.MonitorApp, c.App) {
			return nil, errors.New("wfp: MonitorApp must not be the client executable")
		}
	}
	eps := make([]Endpoint, 0, len(c.Endpoints))
	for _, e := range c.Endpoints {
		addr := e.Addr.Unmap().WithZone("")
		if !addr.IsValid() || addr.IsUnspecified() || e.Port == 0 || (e.Proto != "tcp" && e.Proto != "udp") {
			return nil, fmt.Errorf("wfp: invalid endpoint %v:%d/%s", e.Addr, e.Port, e.Proto)
		}
		e.Addr = addr
		eps = append(eps, e)
	}
	all := []Layer{ConnectV4, ConnectV6, RecvAcceptV4, RecvAcceptV6}
	var out []Filter
	add := func(name string, l Layer, a Action, w uint8, cs ...Condition) {
		out = append(out, Filter{Name: name, Layer: l, Action: a, Weight: w, Conditions: cs})
	}

	if c.MonitorApp != "" {
		for _, l := range all {
			add("monitor", l, Permit, WeightMonitor, Condition{Field: FieldAppID, App: c.MonitorApp})
		}
	}
	for _, l := range all {
		add("loopback", l, Permit, WeightLoopback, Condition{Field: FieldLoopback})
	}
	if c.TUNLUID != 0 {
		for _, l := range all {
			if l.V6() && !c.IPv6Tunnel {
				continue
			}
			add("tun", l, Permit, WeightTUN, Condition{Field: FieldLocalInterface, Num: c.TUNLUID})
		}
	}
	slices.SortFunc(eps, func(a, b Endpoint) int {
		if r := a.Addr.Compare(b.Addr); r != 0 {
			return r
		}
		if a.Port != b.Port {
			return int(a.Port) - int(b.Port)
		}
		return strings.Compare(a.Proto, b.Proto)
	})
	eps = slices.Compact(eps)
	for _, e := range eps {
		l, proto := ConnectV4, uint64(ProtoTCP)
		if e.Addr.Is6() {
			l = ConnectV6
		}
		if e.Proto == "udp" {
			proto = ProtoUDP
		}
		add("endpoint "+netip.AddrPortFrom(e.Addr, e.Port).String()+"/"+e.Proto, l, Permit, WeightEndpoint,
			Condition{Field: FieldAppID, App: c.App},
			Condition{Field: FieldRemoteAddr, Prefix: netip.PrefixFrom(e.Addr, e.Addr.BitLen())},
			Condition{Field: FieldRemotePort, Num: uint64(e.Port)},
			Condition{Field: FieldProtocol, Num: proto})
	}
	for _, l := range []Layer{ConnectV4, ConnectV6} {
		add("dns outside the tunnel", l, Block, WeightDNSBlock,
			Condition{Field: FieldProtocol, Num: ProtoTCP}, Condition{Field: FieldProtocol, Num: ProtoUDP},
			Condition{Field: FieldRemotePort, Num: 53}, Condition{Field: FieldRemotePort, Num: 853})
	}
	for _, l := range []Layer{ConnectV4, RecvAcceptV4} {
		add("dhcpv4", l, Permit, WeightLink, Condition{Field: FieldProtocol, Num: ProtoUDP},
			Condition{Field: FieldLocalPort, Num: 68}, Condition{Field: FieldRemotePort, Num: 67})
	}
	for _, l := range []Layer{ConnectV6, RecvAcceptV6} {
		add("dhcpv6", l, Permit, WeightLink, Condition{Field: FieldProtocol, Num: ProtoUDP},
			Condition{Field: FieldLocalPort, Num: 546}, Condition{Field: FieldRemotePort, Num: 547})
		nd := []Condition{{Field: FieldProtocol, Num: ProtoICMPv6}}
		for t := uint64(133); t <= 137; t++ { // RS, RA, NS, NA, redirect
			nd = append(nd, Condition{Field: FieldICMPType, Num: t})
		}
		add("ipv6 neighbour discovery", l, Permit, WeightLink, nd...)
	}
	lan, err := normalizeLAN(c.LAN)
	if err != nil {
		return nil, err
	}
	var lan4, lan6 []Condition
	for _, p := range lan {
		cond := Condition{Field: FieldRemoteAddr, Prefix: p}
		if p.Addr().Is4() {
			lan4 = append(lan4, cond)
		} else {
			lan6 = append(lan6, cond)
		}
	}
	if len(lan4) > 0 {
		for _, l := range []Layer{ConnectV4, RecvAcceptV4} {
			add("lan", l, Permit, WeightLAN, lan4...)
		}
	}
	if len(lan6) > 0 && c.IPv6Tunnel {
		for _, l := range []Layer{ConnectV6, RecvAcceptV6} {
			add("lan", l, Permit, WeightLAN, lan6...)
		}
	}
	add("block all", ConnectV4, Block, WeightBlockAll)
	add("block all", ConnectV6, Block, WeightBlockAll)
	if !c.InboundReplies {
		add("block inbound", RecvAcceptV4, Block, WeightBlockAll)
	}
	if !c.InboundReplies || !c.IPv6Tunnel {
		add("block inbound", RecvAcceptV6, Block, WeightBlockAll)
	}
	return out, nil
}

func normalizeLAN(in []netip.Prefix) ([]netip.Prefix, error) {
	if len(in) == 0 {
		return nil, nil
	}
	norm := make([]netip.Prefix, 0, len(in))
	for _, p := range in {
		if !p.IsValid() {
			return nil, fmt.Errorf("wfp: invalid LAN prefix %v", p)
		}
		if p.Addr().Is4In6() {
			if p.Bits() < 96 {
				return nil, fmt.Errorf("wfp: invalid IPv4-mapped LAN prefix %v", p)
			}
			p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
		}
		norm = append(norm, p.Masked())
	}
	slices.SortFunc(norm, func(a, b netip.Prefix) int {
		if r := a.Addr().Compare(b.Addr()); r != 0 {
			return r
		}
		return a.Bits() - b.Bits()
	})
	out := make([]netip.Prefix, 0, len(norm))
	for _, p := range norm {
		if len(out) > 0 && out[len(out)-1].Bits() <= p.Bits() && out[len(out)-1].Contains(p.Addr()) {
			continue
		}
		out = append(out, p)
	}
	return out, nil
}

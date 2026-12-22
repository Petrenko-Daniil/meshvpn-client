package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"slices"
	"strconv"

	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/option"
	sjson "github.com/sagernet/sing/common/json"

	"meshvpn.local/client/rules"
	"meshvpn.local/engine/meshbox"
)

// meshTag is the tag of our outbound; route.final points to it.
const meshTag = "mesh"

// boxInstance is the base-engine adapter: the only place that builds, starts
// and stops a meshbox instance. The base is sing-box-lx (ADR-0023), wired in
// through meshvpn.local/engine/meshbox; build tags gate its transports.
type boxInstance struct {
	box *meshbox.Box
}

// mixedTag is the tag of the optional mixed (SOCKS5/HTTP) inbound.
const mixedTag = "in"

// tunTag is the tag of the optional TUN inbound.
const tunTag = "tun"

// newBox builds a meshbox instance with a mixed inbound on listen (if not
// empty), the TUN inbound (if configured) and route.final = mesh. The mesh
// type is registered in a private registry handed to box.Context (no global
// state, no change to sing-box).
func newBox(e *Engine, listen string) (*boxInstance, *meshOutbound, error) {
	cfg, err := boxConfig(&e.cfg, listen)
	if err != nil {
		return nil, nil, err
	}
	raw, err := json.Marshal(cfg)
	if err != nil {
		return nil, nil, err
	}
	var created *meshOutbound
	b, err := meshbox.New(meshbox.Options{
		RawConfig: raw,
		RegisterOutbounds: func(outbounds *outbound.Registry) {
			registerMesh(outbounds, e, func(m *meshOutbound) { created = m })
		},
		PlatformInterface: newPlatformAdapter(&e.cfg),
	})
	if err != nil {
		return nil, nil, fmt.Errorf("engine: %w", err)
	}
	if created == nil {
		_ = b.Close()
		return nil, nil, errors.New("engine: mesh outbound was not created")
	}
	return &boxInstance{box: b}, created, nil
}

// boxConfig renders the sing-box options (pure: tests pin its output).
func boxConfig(c *Config, listen string) (map[string]any, error) {
	var inbounds []any
	if listen != "" {
		host, portStr, err := net.SplitHostPort(listen)
		if err != nil {
			return nil, err
		}
		port, err := strconv.Atoi(portStr)
		if err != nil {
			return nil, fmt.Errorf("engine: listen port: %w", err)
		}
		inbounds = append(inbounds, map[string]any{
			"type": "mixed", "tag": mixedTag, "listen": host, "listen_port": port,
		})
	}
	route := map[string]any{"final": meshTag}
	if c.Protect != nil {
		route["auto_detect_interface"] = true
	} else if c.defaultInterface != "" {
		route["default_interface"] = c.defaultInterface
	}
	cfg := map[string]any{
		"log":      map[string]any{"level": c.LogLevel},
		"inbounds": inbounds,
		"outbounds": []any{
			map[string]any{"type": meshTag, "tag": meshTag},
			map[string]any{"type": "direct", "tag": "direct"},
		},
		"route": route,
	}
	if t := c.TUN; t != nil {
		addTUN(cfg, route, t)
	}
	if err := addLocalRules(cfg, route, c); err != nil {
		return nil, err
	}
	if ctl := c.Control; ctl != nil {
		if err := addControl(cfg, route, ctl); err != nil {
			return nil, err
		}
	}
	return cfg, nil
}

// ValidateLocalRules verifies that rs can be honoured without weakening the
// kill switch for the given TUN configuration. A nil or empty rs or a nil tun
// (proxy mode with no kill switch) is always accepted.
func ValidateLocalRules(tun *TUNConfig, rs *rules.RuleSet) error {
	if tun == nil || rs == nil || rs.Len() == 0 {
		return nil
	}
	for _, r := range rs.Rules() {
		if r.Action != rules.ActionDirect {
			continue
		}
		if tun.GeoSplit == nil || tun.GeoSplit.DirectMark == 0 {
			return fmt.Errorf("engine: rules: direct rule %s cannot be honoured under the kill switch without geo-split direct mark", ruleLabel(r))
		}
		if tun.IPv4Only {
			for _, p := range r.IPCIDR {
				if !p.Addr().Is4() {
					return fmt.Errorf("engine: rules: direct rule %s contains IPv6 CIDR %s, which cannot be honoured while IPv6 is blocked by the kill switch", ruleLabel(r), p)
				}
			}
		}
	}
	return nil
}

func ruleLabel(r rules.Rule) string {
	if r.ID != "" {
		return fmt.Sprintf("%q", r.ID)
	}
	return fmt.Sprintf("index %d", r.Index)
}

// addLocalRules translates local override rules into sing-box route (and, when
// TUN geo-split is active, DNS) rules ahead of the built-in geo-split rules.
// Within each rule, domain_suffix is emitted before ip_cidr to match
// rules.RuleSet.Match semantics (OR, domain_suffix first, strict order).
func addLocalRules(cfg, route map[string]any, c *Config) error {
	if c.Rules == nil || c.Rules.Len() == 0 {
		return nil
	}
	if err := ValidateLocalRules(c.TUN, c.Rules); err != nil {
		return err
	}
	directOut := "direct"
	hasGeoSplit := c.TUN != nil && c.TUN.GeoSplit != nil
	if c.TUN != nil {
		directOut = geoDirectTag
	}

	var routeOverrides []any
	var dnsOverrides []any
	for _, r := range c.Rules.Rules() {
		outbound := meshTag
		dnsServer := "tunnel"
		if r.Action == rules.ActionDirect {
			outbound = directOut
			dnsServer = geoResolverTag
		}
		if len(r.DomainSuffix) > 0 {
			routeOverrides = append(routeOverrides, map[string]any{
				"domain_suffix": r.DomainSuffix,
				"action":        "route",
				"outbound":      outbound,
			})
			if hasGeoSplit {
				dnsOverrides = append(dnsOverrides, map[string]any{
					"domain_suffix": r.DomainSuffix,
					"action":        "route",
					"server":        dnsServer,
				})
			}
		}
		if len(r.IPCIDR) > 0 {
			cidrs := make([]string, len(r.IPCIDR))
			for i, p := range r.IPCIDR {
				cidrs[i] = p.String()
			}
			routeOverrides = append(routeOverrides, map[string]any{
				"ip_cidr":  cidrs,
				"action":   "route",
				"outbound": outbound,
			})
		}
	}

	existing, _ := route["rules"].([]any)
	if hasGeoSplit {
		// Insert ahead of the built-in geo-split rule, keeping sniff,
		// hijack-dns, and port-853 rules first and any trailing rules after.
		split := findGeoSplitRule(existing)
		if split < 0 {
			return errors.New("engine: geo-split route rule not found")
		}
		merged := make([]any, 0, len(existing)+len(routeOverrides))
		merged = append(merged, existing[:split]...)
		merged = append(merged, routeOverrides...)
		merged = append(merged, existing[split:]...)
		route["rules"] = merged
	} else {
		merged := make([]any, 0, len(existing)+len(routeOverrides))
		merged = append(merged, existing...)
		merged = append(merged, routeOverrides...)
		route["rules"] = merged
	}

	if hasGeoSplit && len(dnsOverrides) > 0 {
		dns, _ := cfg["dns"].(map[string]any)
		if dns != nil {
			existingDNS, _ := dns["rules"].([]any)
			mergedDNS := make([]any, 0, len(dnsOverrides)+len(existingDNS))
			mergedDNS = append(mergedDNS, dnsOverrides...)
			mergedDNS = append(mergedDNS, existingDNS...)
			dns["rules"] = mergedDNS
		}
	}
	return nil
}

// findGeoSplitRule locates the built-in geo-split route rule emitted by
// addGeoSplit, returning -1 if absent.
func findGeoSplitRule(existing []any) int {
	want := []string{geoIPTag, geoDomainTag}
	for i, entry := range existing {
		m, ok := entry.(map[string]any)
		if !ok {
			continue
		}
		if m["action"] != "route" || m["outbound"] != geoDirectTag {
			continue
		}
		if rs, ok := m["rule_set"].([]string); ok && slices.Equal(rs, want) {
			return i
		}
	}
	return -1
}

// controlTag is the tag of the control proxy inbound.
const controlTag = "control"

// addControl adds the control proxy inbound and, as the very first route
// rule, sends everything entering it to the mesh outbound: no sniffing,
// no DNS hijack and no geo-split rule can move it to a direct outbound,
// so authority traffic sent into the tunnel never leaves outside it.
// Destinations are passed to the exit as given (domains are resolved
// there, not by a local resolver).
func addControl(cfg, route map[string]any, ctl *ControlConfig) error {
	host, portStr, err := net.SplitHostPort(ctl.Listen)
	if err != nil {
		return err
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		return fmt.Errorf("engine: control port: %w", err)
	}
	cfg["inbounds"] = append(cfg["inbounds"].([]any), map[string]any{
		"type": "mixed", "tag": controlTag, "listen": host, "listen_port": port,
		"users": []any{map[string]any{"username": ctl.Username, "password": ctl.Password}},
	})
	rules, _ := route["rules"].([]any)
	route["rules"] = append([]any{map[string]any{
		"inbound": []string{controlTag}, "action": "route", "outbound": meshTag,
	}}, rules...)
	return nil
}

// addTUN adds the TUN inbound (system stack, no auto_route: the caller owns
// routing) and answers every port-53 query entering it with a resolver
// reached through the mesh outbound.
func addTUN(cfg, route map[string]any, t *TUNConfig) {
	stack := t.Stack
	if stack == "" {
		stack = "system"
	}
	tun := map[string]any{
		"type": "tun", "tag": tunTag,
		"address": []string{t.Address.String()}, "stack": stack,
		"auto_route": false, "dns_mode": "disabled",
	}
	if t.Name != "" {
		tun["interface_name"] = t.Name
	}
	if t.MTU != 0 {
		tun["mtu"] = t.MTU
	}
	cfg["inbounds"] = append(cfg["inbounds"].([]any), tun)
	route["rules"] = []any{map[string]any{
		"inbound": []string{tunTag}, "port": []int{53}, "action": "hijack-dns",
	}}
	host, port := t.DNSServer, 53
	if h, p, err := net.SplitHostPort(t.DNSServer); err == nil {
		if n, err := strconv.Atoi(p); err == nil {
			host, port = h, n
		}
	}
	dns := map[string]any{
		"servers": []any{map[string]any{
			"type": "tcp", "tag": "tunnel", "server": host, "server_port": port, "detour": meshTag,
		}},
		"final": "tunnel",
	}
	if t.IPv4Only {
		dns["strategy"] = "ipv4_only"
	}
	cfg["dns"] = dns
	if t.GeoSplit != nil {
		addGeoSplit(cfg, route, dns, t)
	}
}

// Tags of the geo-split pieces.
const (
	geoDirectTag   = "geo-direct"
	geoIPTag       = "geo-ip"
	geoDomainTag   = "geo-domain"
	geoResolverTag = "domestic"
)

// addGeoSplit routes the rule sets' destinations to a direct outbound that
// marks its sockets, and resolves the domain rule set's names with the
// domestic resolver (also marked, so it leaves outside the tunnel).
//
// Domains of TUN connections (which carry only IP addresses) come from
// the engine's own DNS answers (reverse_mapping) or, for applications
// with their own resolver, from sniffing TLS/HTTP/QUIC. DNS over TLS
// (853) always stays in the tunnel, whatever its address.
func addGeoSplit(cfg, route, dns map[string]any, t *TUNConfig) {
	g := t.GeoSplit
	direct := map[string]any{
		"type": "direct", "tag": geoDirectTag, "routing_mark": g.DirectMark,
		"domain_resolver": geoResolverTag,
	}
	cfg["outbounds"] = append(cfg["outbounds"].([]any), direct)
	route["rule_set"] = []any{
		map[string]any{"type": "local", "tag": geoIPTag, "format": "source", "path": g.IPRuleSet},
		map[string]any{"type": "local", "tag": geoDomainTag, "format": "source", "path": g.DomainRuleSet},
	}
	route["rules"] = []any{
		map[string]any{"inbound": []string{tunTag}, "action": "sniff", "sniffer": []string{"tls", "http", "quic"}},
		map[string]any{"inbound": []string{tunTag}, "port": []int{53}, "action": "hijack-dns"},
		map[string]any{"port": []int{853}, "action": "route", "outbound": meshTag},
		map[string]any{"rule_set": []string{geoIPTag, geoDomainTag}, "action": "route", "outbound": geoDirectTag},
	}
	dns["servers"] = append(dns["servers"].([]any), map[string]any{
		"type": "udp", "tag": geoResolverTag, "server": g.DomesticDNS.String(), "server_port": 53,
		"routing_mark": g.DirectMark,
	})
	dns["rules"] = []any{
		map[string]any{"rule_set": []string{geoDomainTag}, "action": "route", "server": geoResolverTag},
	}
	dns["reverse_mapping"] = true
}

func (b *boxInstance) start() error {
	if err := b.box.Start(); err != nil {
		return fmt.Errorf("engine: %w", err)
	}
	return nil
}

func (b *boxInstance) close() error {
	return b.box.Close()
}

// parseOutbound decodes one outbound hop with the box's registries (hop
// options are typed by the outbound registry, as in box.New).
func parseOutbound(ctx context.Context, raw json.RawMessage) (option.Outbound, error) {
	return meshbox.ParseOutbound(ctx, raw)
}

// parseEndpoint decodes one endpoint hop with the box's endpoint options
// registry (meshbox does not currently export a ParseEndpoint wrapper).
func parseEndpoint(ctx context.Context, raw json.RawMessage) (option.Endpoint, error) {
	return sjson.UnmarshalExtendedContext[option.Endpoint](ctx, raw)
}

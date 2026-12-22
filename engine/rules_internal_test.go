package engine

import (
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"meshvpn.local/client/rules"
	"meshvpn.local/core/path"
)

func mustParseRules(t *testing.T, doc string) *rules.RuleSet {
	t.Helper()
	rs, err := rules.Parse([]byte(doc))
	if err != nil {
		t.Fatalf("rules.Parse: %v", err)
	}
	return rs
}

func testGeoTUN(ipv4Only bool) *TUNConfig {
	return &TUNConfig{
		Name:      "mvtun0",
		Address:   netip.MustParsePrefix("198.18.0.1/29"),
		DNSServer: "1.1.1.1",
		IPv4Only:  ipv4Only,
		GeoSplit: &GeoSplitConfig{
			IPRuleSet:     "/run/meshvpn/geo/geo-ip.json",
			DomainRuleSet: "/run/meshvpn/geo/geo-domain.json",
			DirectMark:    0x4d57,
			DomesticDNS:   netip.MustParseAddr("198.51.100.53"),
		},
	}
}

func TestLocalRulesNilOrEmptyLeavesConfigUnchanged(t *testing.T) {
	empty := mustParseRules(t, `{"version": 1, "rules": []}`)
	for _, rs := range []*rules.RuleSet{nil, empty} {
		// Geo-split TUN.
		baseCfg, err := boxConfig(&Config{LogLevel: "warn", TUN: testGeoTUN(true)}, "")
		if err != nil {
			t.Fatal(err)
		}
		withCfg, err := boxConfig(&Config{LogLevel: "warn", TUN: testGeoTUN(true), Rules: rs}, "")
		if err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(baseCfg, withCfg) {
			t.Fatalf("geo-split config changed with rs=%v", rs)
		}

		// Plain TUN.
		plainTUN := &TUNConfig{
			Name:      "mvtun0",
			Address:   netip.MustParsePrefix("198.18.0.1/29"),
			DNSServer: "1.1.1.1",
			IPv4Only:  true,
		}
		basePlain, err := boxConfig(&Config{LogLevel: "warn", TUN: plainTUN}, "")
		if err != nil {
			t.Fatal(err)
		}
		withPlain, err := boxConfig(&Config{LogLevel: "warn", TUN: plainTUN, Rules: rs}, "")
		if err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(basePlain, withPlain) {
			t.Fatalf("plain TUN config changed with rs=%v", rs)
		}

		// Proxy mode.
		baseProxy, err := boxConfig(&Config{LogLevel: "warn"}, "127.0.0.1:1080")
		if err != nil {
			t.Fatal(err)
		}
		withProxy, err := boxConfig(&Config{LogLevel: "warn", Rules: rs}, "127.0.0.1:1080")
		if err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(baseProxy, withProxy) {
			t.Fatalf("proxy config changed with rs=%v", rs)
		}
	}
}

func TestLocalRulesGeoSplitOrderAndDNS(t *testing.T) {
	rs := mustParseRules(t, `{
		"version": 1,
		"rules": [
			{
				"id": "force-tunnel",
				"domain_suffix": ["blocked.example.ru"],
				"ip_cidr": ["198.51.100.10/32"],
				"action": "tunnel"
			},
			{
				"id": "work-direct",
				"domain_suffix": ["Internal.Example."],
				"ip_cidr": ["192.0.2.0/24"],
				"action": "direct"
			}
		]
	}`)
	cfg, err := boxConfig(&Config{
		LogLevel: "warn",
		Control:  &ControlConfig{Listen: "127.0.0.1:41000", Username: "u", Password: "p"},
		TUN:      testGeoTUN(true),
		Rules:    rs,
	}, "")
	if err != nil {
		t.Fatalf("boxConfig: %v", err)
	}

	route := cfg["route"].(map[string]any)
	if route["final"] != meshTag {
		t.Fatalf("route.final = %v, want %q", route["final"], meshTag)
	}
	gotRules, _ := json.Marshal(route["rules"])
	wantRules, _ := json.Marshal([]any{
		map[string]any{"action": "route", "inbound": []string{"control"}, "outbound": "mesh"},
		map[string]any{"action": "sniff", "inbound": []string{"tun"}, "sniffer": []string{"tls", "http", "quic"}},
		map[string]any{"action": "hijack-dns", "inbound": []string{"tun"}, "port": []int{53}},
		map[string]any{"action": "route", "outbound": "mesh", "port": []int{853}},
		map[string]any{"action": "route", "domain_suffix": []string{"blocked.example.ru"}, "outbound": "mesh"},
		map[string]any{"action": "route", "ip_cidr": []string{"198.51.100.10/32"}, "outbound": "mesh"},
		map[string]any{"action": "route", "domain_suffix": []string{"internal.example"}, "outbound": "geo-direct"},
		map[string]any{"action": "route", "ip_cidr": []string{"192.0.2.0/24"}, "outbound": "geo-direct"},
		map[string]any{"action": "route", "outbound": "geo-direct", "rule_set": []string{"geo-ip", "geo-domain"}},
	})
	if string(gotRules) != string(wantRules) {
		t.Fatalf("route.rules mismatch:\ngot:  %s\nwant: %s", gotRules, wantRules)
	}

	dns := cfg["dns"].(map[string]any)
	if dns["final"] != "tunnel" {
		t.Fatalf("dns.final = %v, want tunnel", dns["final"])
	}
	gotDNS, _ := json.Marshal(dns["rules"])
	wantDNS, _ := json.Marshal([]any{
		map[string]any{"action": "route", "domain_suffix": []string{"blocked.example.ru"}, "server": "tunnel"},
		map[string]any{"action": "route", "domain_suffix": []string{"internal.example"}, "server": "domestic"},
		map[string]any{"action": "route", "rule_set": []string{"geo-domain"}, "server": "domestic"},
	})
	if string(gotDNS) != string(wantDNS) {
		t.Fatalf("dns.rules mismatch:\ngot:  %s\nwant: %s", gotDNS, wantDNS)
	}
}

func TestLocalRulesKillSwitchRejection(t *testing.T) {
	directDomain := mustParseRules(t, `{
		"version": 1,
		"rules": [{"id": "d1", "domain_suffix": ["internal.example"], "action": "direct"}]
	}`)
	directV4 := mustParseRules(t, `{
		"version": 1,
		"rules": [{"id": "d2", "ip_cidr": ["192.0.2.0/24"], "action": "direct"}]
	}`)
	directV6 := mustParseRules(t, `{
		"version": 1,
		"rules": [{"id": "d6", "ip_cidr": ["2001:db8::/32"], "action": "direct"}]
	}`)
	tunnelV6 := mustParseRules(t, `{
		"version": 1,
		"rules": [{"id": "t6", "ip_cidr": ["2001:db8::/32"], "action": "tunnel"}]
	}`)

	plainTUN := &TUNConfig{
		Name:      "mvtun0",
		Address:   netip.MustParsePrefix("198.18.0.1/29"),
		DNSServer: "1.1.1.1",
		IPv4Only:  true,
	}

	// Direct rules without geo-split direct mark must be rejected under TUN.
	for _, tc := range []struct {
		name string
		rs   *rules.RuleSet
		id   string
	}{
		{"domain", directDomain, "d1"},
		{"ipv4", directV4, "d2"},
		{"ipv6", directV6, "d6"},
	} {
		t.Run("no_geosplit_"+tc.name, func(t *testing.T) {
			_, err := boxConfig(&Config{LogLevel: "warn", TUN: plainTUN, Rules: tc.rs}, "")
			if err == nil {
				t.Fatal("expected error when direct rule cannot be honoured under kill switch")
			}
			if !strings.Contains(err.Error(), "kill switch") || !strings.Contains(err.Error(), tc.id) {
				t.Fatalf("unexpected error: %v", err)
			}
		})
	}

	// Geo-split with zero DirectMark must also be rejected.
	zeroMarkTUN := testGeoTUN(true)
	zeroMarkTUN.GeoSplit.DirectMark = 0
	if _, err := boxConfig(&Config{LogLevel: "warn", TUN: zeroMarkTUN, Rules: directV4}, ""); err == nil {
		t.Fatal("expected error when DirectMark is zero")
	}

	// Direct IPv6 CIDR while IPv6 is blocked must be rejected.
	_, err := boxConfig(&Config{LogLevel: "warn", TUN: testGeoTUN(true), Rules: directV6}, "")
	if err == nil {
		t.Fatal("expected error for direct IPv6 rule while IPv4Only is true")
	}
	if !strings.Contains(err.Error(), "IPv6") || !strings.Contains(err.Error(), "kill switch") || !strings.Contains(err.Error(), "d6") {
		t.Fatalf("unexpected error: %v", err)
	}

	// Direct IPv6 CIDR is accepted only when IPv6 is tunneled (not blocked).
	if _, err := boxConfig(&Config{LogLevel: "warn", TUN: testGeoTUN(false), Rules: directV6}, ""); err != nil {
		t.Fatalf("direct IPv6 rejected with IPv4Only=false: %v", err)
	}

	// Tunnel-only rules are accepted even without geo-split or with IPv4Only.
	cfg, err := boxConfig(&Config{LogLevel: "warn", TUN: plainTUN, Rules: tunnelV6}, "")
	if err != nil {
		t.Fatalf("tunnel rule rejected on plain TUN: %v", err)
	}
	got, _ := json.Marshal(cfg["route"].(map[string]any)["rules"])
	want, _ := json.Marshal([]any{
		map[string]any{"action": "hijack-dns", "inbound": []string{"tun"}, "port": []int{53}},
		map[string]any{"action": "route", "ip_cidr": []string{"2001:db8::/32"}, "outbound": "mesh"},
	})
	if string(got) != string(want) {
		t.Fatalf("plain TUN tunnel rules:\ngot:  %s\nwant: %s", got, want)
	}
}

func TestLocalRulesProxyMode(t *testing.T) {
	rs := mustParseRules(t, `{
		"version": 1,
		"rules": [
			{"id": "d", "domain_suffix": ["local.example"], "ip_cidr": ["192.0.2.0/24"], "action": "direct"},
			{"id": "t", "domain_suffix": ["tun.example"], "action": "tunnel"}
		]
	}`)
	cfg, err := boxConfig(&Config{
		LogLevel: "warn",
		Control:  &ControlConfig{Listen: "127.0.0.1:41000", Username: "u", Password: "p"},
		Rules:    rs,
	}, "127.0.0.1:1080")
	if err != nil {
		t.Fatalf("boxConfig: %v", err)
	}
	got, _ := json.Marshal(cfg["route"].(map[string]any)["rules"])
	want, _ := json.Marshal([]any{
		map[string]any{"action": "route", "inbound": []string{"control"}, "outbound": "mesh"},
		map[string]any{"action": "route", "domain_suffix": []string{"local.example"}, "outbound": "direct"},
		map[string]any{"action": "route", "ip_cidr": []string{"192.0.2.0/24"}, "outbound": "direct"},
		map[string]any{"action": "route", "domain_suffix": []string{"tun.example"}, "outbound": "mesh"},
	})
	if string(got) != string(want) {
		t.Fatalf("proxy mode route.rules:\ngot:  %s\nwant: %s", got, want)
	}
}

// TestLocalRulesAcceptedByMeshbox builds (without starting) a meshbox instance
// with TUN + geo-split + local override rules to verify sing-box accepts the
// generated route and DNS rules.
func TestLocalRulesAcceptedByMeshbox(t *testing.T) {
	dir := t.TempDir()
	ipPath := filepath.Join(dir, "geo-ip.json")
	domPath := filepath.Join(dir, "geo-domain.json")
	if err := os.WriteFile(ipPath, []byte(`{"version":3,"rules":[{"ip_cidr":["198.51.100.0/24"]}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(domPath, []byte(`{"version":3,"rules":[{"domain_suffix":["example.ru"]}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	rs := mustParseRules(t, `{
		"version": 1,
		"rules": [
			{"id": "t", "domain_suffix": ["blocked.example.ru"], "ip_cidr": ["198.51.100.10/32"], "action": "tunnel"},
			{"id": "d", "domain_suffix": ["internal.example"], "ip_cidr": ["192.0.2.0/24"], "action": "direct"}
		]
	}`)
	eng, err := New(Config{
		Decider:  noopDecider{},
		Resolver: func(path.PathSpec) ([]json.RawMessage, error) { return nil, nil },
		LogLevel: "error",
		Control:  &ControlConfig{Listen: "127.0.0.1:0", Username: "u", Password: "p"},
		Rules:    rs,
		TUN: &TUNConfig{
			Name:      "mvtun0",
			Address:   netip.MustParsePrefix("198.18.0.1/29"),
			DNSServer: "1.1.1.1",
			IPv4Only:  true,
			GeoSplit: &GeoSplitConfig{
				IPRuleSet:     ipPath,
				DomainRuleSet: domPath,
				DirectMark:    0x4d57,
				DomesticDNS:   netip.MustParseAddr("198.51.100.53"),
			},
		},
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if err := eng.Shutdown(); err != nil {
		t.Fatalf("Shutdown: %v", err)
	}
}

func TestLocalRulesLocateGeoSplitExplicitly(t *testing.T) {
	rs := mustParseRules(t, `{
		"version": 1,
		"rules": [{"id": "t", "domain_suffix": ["override.example"], "action": "tunnel"}]
	}`)
	geoRule := map[string]any{"rule_set": []string{geoIPTag, geoDomainTag}, "action": "route", "outbound": geoDirectTag}
	trailingRule := map[string]any{"ip_cidr": []string{"192.0.2.0/24"}, "action": "route", "outbound": meshTag}
	cfg := map[string]any{
		"dns": map[string]any{"rules": []any{}},
	}
	route := map[string]any{
		"rules": []any{
			map[string]any{"inbound": []string{tunTag}, "action": "sniff", "sniffer": []string{"tls", "http", "quic"}},
			map[string]any{"inbound": []string{tunTag}, "port": []int{53}, "action": "hijack-dns"},
			map[string]any{"port": []int{853}, "action": "route", "outbound": meshTag},
			geoRule,
			trailingRule,
		},
	}
	if err := addLocalRules(cfg, route, &Config{TUN: testGeoTUN(true), Rules: rs}); err != nil {
		t.Fatalf("addLocalRules: %v", err)
	}
	got, _ := json.Marshal(route["rules"])
	want, _ := json.Marshal([]any{
		map[string]any{"action": "sniff", "inbound": []string{"tun"}, "sniffer": []string{"tls", "http", "quic"}},
		map[string]any{"action": "hijack-dns", "inbound": []string{"tun"}, "port": []int{53}},
		map[string]any{"action": "route", "outbound": "mesh", "port": []int{853}},
		map[string]any{"action": "route", "domain_suffix": []string{"override.example"}, "outbound": "mesh"},
		geoRule,
		trailingRule,
	})
	if string(got) != string(want) {
		t.Fatalf("local rule was not inserted immediately before geo-split rule:\ngot:  %s\nwant: %s", got, want)
	}

	// Missing geo-split rule must return an explicit error instead of guessing len-1.
	badRoute := map[string]any{
		"rules": []any{
			map[string]any{"inbound": []string{tunTag}, "port": []int{53}, "action": "hijack-dns"},
		},
	}
	if err := addLocalRules(map[string]any{}, badRoute, &Config{TUN: testGeoTUN(true), Rules: rs}); err == nil {
		t.Fatal("expected error when geo-split route rule is missing")
	}
}

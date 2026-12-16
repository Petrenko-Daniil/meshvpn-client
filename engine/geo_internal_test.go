package engine

import (
	"encoding/json"
	"flag"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

var update = flag.Bool("update", false, "rewrite golden files")

// TestGeoSplitConfigGolden pins the sing-box options of the system-wide
// mode with geo-split: the direct outbound and the domestic resolver carry
// the direct mark, DoT stays on mesh, only the domain rule set picks the
// domestic resolver, and everything else keeps route.final = mesh and
// dns.final = tunnel.
func TestGeoSplitConfigGolden(t *testing.T) {
	c := Config{LogLevel: "warn", TUN: &TUNConfig{
		Name: "mvtun0", Address: netip.MustParsePrefix("198.18.0.1/29"), DNSServer: "1.1.1.1", IPv4Only: true,
		GeoSplit: &GeoSplitConfig{
			IPRuleSet: "/run/meshvpn/geo/geo-ip.json", DomainRuleSet: "/run/meshvpn/geo/geo-domain.json",
			DirectMark: 0x4d57, DomesticDNS: netip.MustParseAddr("198.51.100.53"),
		},
	}}
	cfg, err := boxConfig(&c, "")
	if err != nil {
		t.Fatal(err)
	}
	got, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	got = append(got, '\n')
	path := filepath.Join("testdata", "tun_geo.json")
	if *update {
		if err := os.WriteFile(path, got, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(path) //nolint:gosec // fixed test path
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(want) {
		t.Fatalf("box config changed (run with -update to accept):\n%s", got)
	}
	// Without geo-split nothing of it appears.
	c.TUN.GeoSplit = nil
	plain, _ := boxConfig(&c, "")
	b, _ := json.Marshal(plain)
	for _, s := range []string{"geo-direct", "routing_mark", "rule_set", "domestic", "sniff"} {
		if strings.Contains(string(b), s) {
			t.Errorf("plain TUN config mentions %q: %s", s, b)
		}
	}
}

// TestControlRuleFirst: the control proxy's route rule precedes the TUN
// DNS hijack and every geo-split rule, so traffic entering it can only
// take the mesh outbound (issue #19: no loop back to the bypass).
func TestControlRuleFirst(t *testing.T) {
	c := Config{LogLevel: "warn", Control: &ControlConfig{Listen: "127.0.0.1:41000", Username: "u", Password: "p"},
		TUN: &TUNConfig{
			Name: "mvtun0", Address: netip.MustParsePrefix("198.18.0.1/29"), DNSServer: "1.1.1.1",
			GeoSplit: &GeoSplitConfig{
				IPRuleSet: "/run/meshvpn/geo/geo-ip.json", DomainRuleSet: "/run/meshvpn/geo/geo-domain.json",
				DirectMark: 0x4d57, DomesticDNS: netip.MustParseAddr("198.51.100.53"),
			},
		}}
	for _, geo := range []bool{true, false} {
		if !geo {
			c.TUN.GeoSplit = nil
		}
		cfg, err := boxConfig(&c, "")
		if err != nil {
			t.Fatal(err)
		}
		rules := cfg["route"].(map[string]any)["rules"].([]any)
		first, _ := json.Marshal(rules[0])
		if want := `{"action":"route","inbound":["control"],"outbound":"mesh"}`; string(first) != want {
			t.Fatalf("geo=%v first rule %s, want %s", geo, first, want)
		}
		var found bool
		for _, in := range cfg["inbounds"].([]any) {
			m := in.(map[string]any)
			if m["tag"] == controlTag {
				found = m["listen"] == "127.0.0.1" && m["listen_port"] == 41000 && m["users"] != nil
			}
		}
		if !found {
			t.Fatalf("geo=%v control inbound missing or wrong: %v", geo, cfg["inbounds"])
		}
	}
	// Without TUN (proxy mode) the rule is still first.
	c.TUN = nil
	cfg, err := boxConfig(&c, "127.0.0.1:1080")
	if err != nil {
		t.Fatal(err)
	}
	if n := len(cfg["route"].(map[string]any)["rules"].([]any)); n != 1 {
		t.Fatalf("proxy mode rules = %d, want 1", n)
	}
}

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

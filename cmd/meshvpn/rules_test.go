package main

import (
	"flag"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"meshvpn.local/client/engine"
)

func TestLoadRulesFile(t *testing.T) {
	if rs, err := loadRulesFile(""); err != nil || rs != nil {
		t.Fatalf("empty path: rs=%v err=%v", rs, err)
	}

	dir := t.TempDir()
	valid := filepath.Join(dir, "rules.json")
	if err := os.WriteFile(valid, []byte(`{
		"version": 1,
		"rules": [
			{"id": "work", "domain_suffix": ["internal.example"], "action": "direct"},
			{"id": "fallback", "ip_cidr": ["0.0.0.0/0"], "action": "tunnel"}
		]
	}`), 0o600); err != nil {
		t.Fatal(err)
	}
	rs, err := loadRulesFile(valid)
	if err != nil {
		t.Fatalf("valid file: %v", err)
	}
	if rs.Len() != 2 {
		t.Fatalf("len = %d, want 2", rs.Len())
	}

	missing := filepath.Join(dir, "missing.json")
	if _, err := loadRulesFile(missing); err == nil || !strings.Contains(err.Error(), "--rules") {
		t.Fatalf("missing file: err=%v", err)
	}

	invalid := filepath.Join(dir, "bad.json")
	if err := os.WriteFile(invalid, []byte(`{"version": 1, "rules": [{"action": "direct", "ip_cidr": ["0.0.0.0/0"]}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadRulesFile(invalid); err == nil || !strings.Contains(err.Error(), "--rules") {
		t.Fatalf("invalid file: err=%v", err)
	}
}

func TestRulesFlagAndKillSwitchValidation(t *testing.T) {
	fs := flag.NewFlagSet("up", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	rf := addRulesFlag(fs)
	if err := fs.Parse(nil); err != nil {
		t.Fatal(err)
	}
	if *rf != "" {
		t.Fatalf("default --rules = %q, want empty", *rf)
	}

	dir := t.TempDir()
	directPath := filepath.Join(dir, "direct.json")
	if err := os.WriteFile(directPath, []byte(`{
		"version": 1,
		"rules": [{"id": "d", "ip_cidr": ["192.0.2.0/24"], "action": "direct"}]
	}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := fs.Parse([]string{"--rules", directPath}); err != nil {
		t.Fatal(err)
	}
	rs, err := loadRulesFile(*rf)
	if err != nil {
		t.Fatal(err)
	}

	// Without geo-split (e.g. --geo-split=false or Windows), direct rules must fail.
	noGeo := &engine.TUNConfig{
		Name:      "mvtun0",
		Address:   netip.MustParsePrefix("198.18.0.1/29"),
		DNSServer: "1.1.1.1",
		IPv4Only:  true,
	}
	if err := engine.ValidateLocalRules(noGeo, rs); err == nil || !strings.Contains(err.Error(), "kill switch") {
		t.Fatalf("no geo-split: err=%v, want kill switch error", err)
	}

	// With geo-split direct mark, IPv4 direct rules pass.
	withGeo := &engine.TUNConfig{
		Name:      "mvtun0",
		Address:   netip.MustParsePrefix("198.18.0.1/29"),
		DNSServer: "1.1.1.1",
		IPv4Only:  true,
		GeoSplit: &engine.GeoSplitConfig{
			IPRuleSet:     "/run/meshvpn/geo/geo-ip.json",
			DomainRuleSet: "/run/meshvpn/geo/geo-domain.json",
			DirectMark:    defaultDirectMark,
			DomesticDNS:   netip.MustParseAddr("198.51.100.53"),
		},
	}
	if err := engine.ValidateLocalRules(withGeo, rs); err != nil {
		t.Fatalf("with geo-split: %v", err)
	}
}

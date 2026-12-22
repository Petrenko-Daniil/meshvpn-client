package main

import (
	"bytes"
	"encoding/json"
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

func TestRulesCheckCLI(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "rules.json")
	if err := os.WriteFile(path, []byte(`{
		"version": 1,
		"rules": [
			{"id": "api-tunnel", "domain_suffix": ["api.example.com"], "action": "tunnel"},
			{"id": "work-direct", "domain_suffix": ["example.com", "сайт.рф"], "ip_cidr": ["192.0.2.0/24", "2001:db8::/32"], "action": "direct"},
			{"ip_cidr": ["0.0.0.0/0"], "action": "tunnel"}
		]
	}`), 0o600); err != nil {
		t.Fatal(err)
	}

	// Validate only (text and JSON).
	var out, errBuf bytes.Buffer
	if code := dispatch([]string{"rules", "check", path}, &out, &errBuf); code != 0 {
		t.Fatalf("validate exit=%d stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "ok: ") || !strings.Contains(out.String(), "rules=3, direct=1, tunnel=2, domains=3, cidrs=3") {
		t.Fatalf("unexpected validate output: %q", out.String())
	}

	out.Reset()
	errBuf.Reset()
	if code := dispatch([]string{"rules", "check", "--json", path}, &out, &errBuf); code != 0 {
		t.Fatalf("validate json exit=%d stderr=%s", code, errBuf.String())
	}
	var valRep rulesCheckReport
	if err := json.Unmarshal(out.Bytes(), &valRep); err != nil {
		t.Fatalf("invalid json: %v\n%s", err, out.String())
	}
	if !valRep.Valid || valRep.Version != 1 || valRep.Rules != 3 || valRep.Direct != 1 || valRep.Tunnel != 2 || valRep.Domains != 3 || valRep.CIDRs != 3 || valRep.Query != nil || valRep.Matched != nil {
		t.Fatalf("unexpected validate report: %+v", valRep)
	}

	// Domain match with interleaved flag ordering and IDN.
	for _, args := range [][]string{
		{"rules", "check", path, "--domain", "v2.API.example.com."},
		{"rules", "check", "--domain", "v2.API.example.com.", path},
	} {
		out.Reset()
		errBuf.Reset()
		if code := dispatch(args, &out, &errBuf); code != 0 {
			t.Fatalf("%v exit=%d stderr=%s", args, code, errBuf.String())
		}
		if !strings.Contains(out.String(), "match: rule[0] id=api-tunnel action=tunnel kind=domain_suffix matched=api.example.com source=local_override") {
			t.Fatalf("%v unexpected output: %q", args, out.String())
		}
	}

	// IDN domain match (JSON).
	out.Reset()
	errBuf.Reset()
	if code := dispatch([]string{"rules", "check", path, "--domain", "сайт.РФ", "--json"}, &out, &errBuf); code != 0 {
		t.Fatalf("idn exit=%d stderr=%s", code, errBuf.String())
	}
	var idnRep rulesCheckReport
	if err := json.Unmarshal(out.Bytes(), &idnRep); err != nil {
		t.Fatalf("idn json: %v", err)
	}
	if idnRep.Matched == nil || !*idnRep.Matched || idnRep.Match == nil || idnRep.Match.RuleIndex != 1 || idnRep.Match.RuleID != "work-direct" || idnRep.Match.Action != "direct" || idnRep.Match.Matched != "xn--80aswg.xn--p1ai" {
		t.Fatalf("unexpected idn report: %+v", idnRep)
	}

	// IP match without rule ID (falls through to catch-all rule[2]).
	out.Reset()
	errBuf.Reset()
	if code := dispatch([]string{"rules", "check", path, "--ip", "198.51.100.7"}, &out, &errBuf); code != 0 {
		t.Fatalf("ip exit=%d stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "match: rule[2] action=tunnel kind=ip_cidr matched=0.0.0.0/0 source=local_override") {
		t.Fatalf("unexpected ip output: %q", out.String())
	}

	// IPv4-mapped IPv6 unmaps before matching.
	out.Reset()
	errBuf.Reset()
	if code := dispatch([]string{"rules", "check", path, "--ip", "::ffff:192.0.2.9", "--json"}, &out, &errBuf); code != 0 {
		t.Fatalf("mapped ip exit=%d stderr=%s", code, errBuf.String())
	}
	var mappedRep rulesCheckReport
	if err := json.Unmarshal(out.Bytes(), &mappedRep); err != nil {
		t.Fatalf("mapped json: %v", err)
	}
	if mappedRep.Matched == nil || !*mappedRep.Matched || mappedRep.Match == nil || mappedRep.Match.RuleIndex != 1 || mappedRep.Match.Matched != "192.0.2.0/24" || mappedRep.Query == nil || mappedRep.Query.IP != "192.0.2.9" {
		t.Fatalf("unexpected mapped report: %+v", mappedRep)
	}

	// Combined domain + IP: domain_suffix in rule[0] beats IP match in rule[1].
	out.Reset()
	errBuf.Reset()
	if code := dispatch([]string{"rules", "check", path, "--domain", "api.example.com", "--ip", "192.0.2.10", "--json"}, &out, &errBuf); code != 0 {
		t.Fatalf("combined exit=%d stderr=%s", code, errBuf.String())
	}
	var combRep rulesCheckReport
	if err := json.Unmarshal(out.Bytes(), &combRep); err != nil {
		t.Fatalf("combined json: %v", err)
	}
	if combRep.Match == nil || combRep.Match.RuleIndex != 0 || combRep.Match.MatchKind != "domain_suffix" {
		t.Fatalf("unexpected combined report: %+v", combRep)
	}

	// No match still exits 0.
	out.Reset()
	errBuf.Reset()
	if code := dispatch([]string{"rules", "check", path, "--domain", "unmatched.example", "--json"}, &out, &errBuf); code != 0 {
		t.Fatalf("unmatched exit=%d stderr=%s", code, errBuf.String())
	}
	var noMatchRep rulesCheckReport
	if err := json.Unmarshal(out.Bytes(), &noMatchRep); err != nil {
		t.Fatalf("unmatched json: %v", err)
	}
	if !noMatchRep.Valid || noMatchRep.Matched == nil || *noMatchRep.Matched || noMatchRep.Match != nil {
		t.Fatalf("unexpected unmatched report: %+v", noMatchRep)
	}

	out.Reset()
	errBuf.Reset()
	if code := dispatch([]string{"rules", "check", path, "--domain", "unmatched.example"}, &out, &errBuf); code != 0 {
		t.Fatalf("unmatched text exit=%d stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "no match") {
		t.Fatalf("expected 'no match' in %q", out.String())
	}
}

func TestRulesCheckErrorsAndHelp(t *testing.T) {
	dir := t.TempDir()
	valid := filepath.Join(dir, "ok.json")
	if err := os.WriteFile(valid, []byte(`{"version":1,"rules":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	bad := filepath.Join(dir, "bad.json")
	if err := os.WriteFile(bad, []byte(`{"version":1,"rules":[{"action":"direct","ip_cidr":["0.0.0.0/0"]}]}`), 0o600); err != nil {
		t.Fatal(err)
	}

	var out, errBuf bytes.Buffer
	for _, args := range [][]string{
		{"rules"},
		{"rules", "unknown"},
		{"rules", "check"},
		{"rules", "check", valid, bad},
		{"rules", "check", filepath.Join(dir, "missing.json")},
		{"rules", "check", bad},
		{"rules", "check", valid, "--domain", ""},
		{"rules", "check", valid, "--domain", "https://example.com"},
		{"rules", "check", valid, "--domain", "192.0.2.1"},
		{"rules", "check", valid, "--domain", "*.example.com"},
		{"rules", "check", valid, "--ip", "not-an-ip"},
		{"rules", "check", valid, "--ip", "fe80::1%eth0"},
	} {
		out.Reset()
		errBuf.Reset()
		if code := dispatch(args, &out, &errBuf); code == 0 {
			t.Fatalf("%v succeeded, want non-zero", args)
		}
	}

	out.Reset()
	errBuf.Reset()
	if code := dispatch([]string{"--help"}, &out, &errBuf); code != 0 {
		t.Fatalf("--help exit=%d", code)
	}
	for _, want := range []string{
		"meshvpn rules check FILE [--domain X | --ip Y] [--json]",
		"meshvpn doctor [--state-dir DIR] [--rules FILE] [--timeout 5s] [--json]",
	} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("usage missing %q:\n%s", want, out.String())
		}
	}
}

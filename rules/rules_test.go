package rules

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"reflect"
	"strings"
	"testing"
)

func TestParseAndNormalize(t *testing.T) {
	doc := `{
		"version": 1,
		"rules": [
			{
				"id": "work-direct",
				"domain_suffix": ["Example.COM", ".sub.example.net", "*.Wild.Example.", "пример.рф", "example.com"],
				"ip_cidr": ["192.0.2.7/24", "198.51.100.5", "::ffff:203.0.113.9", "2001:db8:abcd::1/32", "192.0.2.0/24"],
				"action": "direct"
			},
			{
				"id": "catch-all-tunnel",
				"ip_cidr": ["0.0.0.0/0", "::/0"],
				"action": "tunnel"
			}
		]
	}`

	rs, err := Parse([]byte(doc))
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}
	if rs.Version() != FormatVersion {
		t.Fatalf("version = %d, want %d", rs.Version(), FormatVersion)
	}
	if rs.Len() != 2 {
		t.Fatalf("len = %d, want 2", rs.Len())
	}

	got := rs.Rules()
	wantDomains := []string{"example.com", "sub.example.net", "wild.example", "xn--e1afmkfd.xn--p1ai"}
	if !reflect.DeepEqual(got[0].DomainSuffix, wantDomains) {
		t.Fatalf("domains = %v, want %v", got[0].DomainSuffix, wantDomains)
	}
	wantCIDRs := []netip.Prefix{
		netip.MustParsePrefix("192.0.2.0/24"),
		netip.MustParsePrefix("198.51.100.5/32"),
		netip.MustParsePrefix("203.0.113.9/32"),
		netip.MustParsePrefix("2001:db8::/32"),
	}
	if !reflect.DeepEqual(got[0].IPCIDR, wantCIDRs) {
		t.Fatalf("cidrs = %v, want %v", got[0].IPCIDR, wantCIDRs)
	}
	if got[0].ID != "work-direct" || got[0].Index != 0 || got[0].Action != ActionDirect {
		t.Fatalf("rule[0] = %+v", got[0])
	}
	if got[1].ID != "catch-all-tunnel" || got[1].Index != 1 || got[1].Action != ActionTunnel {
		t.Fatalf("rule[1] = %+v", got[1])
	}

	// Mutating the returned slice must not affect subsequent matches or reads.
	got[0].DomainSuffix[0] = "mutated.example"
	got[0].IPCIDR[0] = netip.MustParsePrefix("198.51.100.0/24")
	d, ok := rs.Match(Target{Domain: "example.com"})
	if !ok || d.Matched != "example.com" || d.Action != ActionDirect {
		t.Fatalf("mutation leaked into RuleSet: ok=%v decision=%+v", ok, d)
	}
}

func TestParseEmptyRulesAllowed(t *testing.T) {
	rs, err := Parse([]byte(`{"version":1,"rules":[]}`))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if rs.Len() != 0 {
		t.Fatalf("len = %d, want 0", rs.Len())
	}
	if d, ok := rs.Match(Target{Domain: "example.com", Addr: netip.MustParseAddr("192.0.2.1")}); ok {
		t.Fatalf("expected no match, got %+v", d)
	}
}

func TestMatchOrderFirstMatchWins(t *testing.T) {
	doc := `{
		"version": 1,
		"rules": [
			{
				"id": "override-tunnel",
				"domain_suffix": ["api.example.com"],
				"action": "tunnel"
			},
			{
				"id": "parent-direct",
				"domain_suffix": ["example.com"],
				"ip_cidr": ["192.0.2.0/24", "2001:db8::/32"],
				"action": "direct"
			},
			{
				"id": "shadowed-tunnel",
				"domain_suffix": ["api.example.com"],
				"ip_cidr": ["192.0.2.10/32"],
				"action": "tunnel"
			}
		]
	}`
	rs, err := Parse([]byte(doc))
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}

	tests := []struct {
		name      string
		target    Target
		wantOK    bool
		wantRule  string
		wantIdx   int
		wantAct   Action
		wantKind  MatchKind
		wantMatch string
	}{
		{
			name:      "exact subdomain matches first rule",
			target:    Target{Domain: "API.example.com."},
			wantOK:    true,
			wantRule:  "override-tunnel",
			wantIdx:   0,
			wantAct:   ActionTunnel,
			wantKind:  MatchDomain,
			wantMatch: "api.example.com",
		},
		{
			name:      "nested subdomain matches first rule",
			target:    Target{Domain: "v2.api.example.com"},
			wantOK:    true,
			wantRule:  "override-tunnel",
			wantIdx:   0,
			wantAct:   ActionTunnel,
			wantKind:  MatchDomain,
			wantMatch: "api.example.com",
		},
		{
			name:      "first rule beats broader second rule even when second matches CIDR",
			target:    Target{Domain: "api.example.com", Addr: netip.MustParseAddr("192.0.2.10")},
			wantOK:    true,
			wantRule:  "override-tunnel",
			wantIdx:   0,
			wantAct:   ActionTunnel,
			wantKind:  MatchDomain,
			wantMatch: "api.example.com",
		},
		{
			name:      "parent domain matches second rule",
			target:    Target{Domain: "www.example.com"},
			wantOK:    true,
			wantRule:  "parent-direct",
			wantIdx:   1,
			wantAct:   ActionDirect,
			wantKind:  MatchDomain,
			wantMatch: "example.com",
		},
		{
			name:   "domain suffix requires label boundary",
			target: Target{Domain: "notexample.com"},
			wantOK: false,
		},
		{
			name:      "cidr match on second rule beats third rule",
			target:    Target{Addr: netip.MustParseAddr("192.0.2.10")},
			wantOK:    true,
			wantRule:  "parent-direct",
			wantIdx:   1,
			wantAct:   ActionDirect,
			wantKind:  MatchCIDR,
			wantMatch: "192.0.2.0/24",
		},
		{
			name:      "v4-in-v6 query unmaps before CIDR match",
			target:    Target{Addr: netip.MustParseAddr("::ffff:192.0.2.20")},
			wantOK:    true,
			wantRule:  "parent-direct",
			wantIdx:   1,
			wantAct:   ActionDirect,
			wantKind:  MatchCIDR,
			wantMatch: "192.0.2.0/24",
		},
		{
			name:      "within rule domain_suffix wins over ip_cidr",
			target:    Target{Domain: "example.com", Addr: netip.MustParseAddr("192.0.2.99")},
			wantOK:    true,
			wantRule:  "parent-direct",
			wantIdx:   1,
			wantAct:   ActionDirect,
			wantKind:  MatchDomain,
			wantMatch: "example.com",
		},
		{
			name:      "invalid domain still evaluates addr",
			target:    Target{Domain: "bad domain", Addr: netip.MustParseAddr("192.0.2.1")},
			wantOK:    true,
			wantRule:  "parent-direct",
			wantIdx:   1,
			wantAct:   ActionDirect,
			wantKind:  MatchCIDR,
			wantMatch: "192.0.2.0/24",
		},
		{
			name:   "IP literal in domain field does not match domain suffix",
			target: Target{Domain: "192.0.2.1"},
			wantOK: false,
		},
		{
			name:   "zoned IPv6 query ignored",
			target: Target{Addr: netip.MustParseAddr("2001:db8::1").WithZone("eth0")},
			wantOK: false,
		},
		{
			name:   "unmatched destination",
			target: Target{Domain: "other.org", Addr: netip.MustParseAddr("198.51.100.1")},
			wantOK: false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			d, ok := rs.Match(tc.target)
			if ok != tc.wantOK {
				t.Fatalf("ok = %v, want %v (decision=%+v)", ok, tc.wantOK, d)
			}
			if !tc.wantOK {
				return
			}
			want := Decision{
				RuleIndex: tc.wantIdx,
				RuleID:    tc.wantRule,
				Source:    SourceLocalOverride,
				Action:    tc.wantAct,
				MatchKind: tc.wantKind,
				Matched:   tc.wantMatch,
			}
			if d != want {
				t.Fatalf("decision = %+v, want %+v", d, want)
			}
		})
	}
}

func TestMatchIDNAndNilReceiver(t *testing.T) {
	var nilRS *RuleSet
	if nilRS.Len() != 0 || nilRS.Version() != 0 || nilRS.Rules() != nil {
		t.Fatalf("unexpected nil RuleSet accessor result")
	}
	if _, ok := nilRS.Match(Target{Domain: "example.com"}); ok {
		t.Fatalf("nil RuleSet matched")
	}

	rs, err := Parse([]byte(`{"version":1,"rules":[{"domain_suffix":["сайт.рф"],"action":"direct"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	d, ok := rs.Match(Target{Domain: "sub.сайт.РФ"})
	if !ok || d.Matched != "xn--80aswg.xn--p1ai" || d.Action != ActionDirect {
		t.Fatalf("IDN match failed: ok=%v decision=%+v", ok, d)
	}

	// Single-label IDN suffix remains allowed on tunnel rules.
	tunRS, err := Parse([]byte(`{"version":1,"rules":[{"domain_suffix":["рф"],"action":"tunnel"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	td, ok := tunRS.Match(Target{Domain: "сайт.РФ"})
	if !ok || td.Matched != "xn--p1ai" || td.Action != ActionTunnel {
		t.Fatalf("tunnel IDN match failed: ok=%v decision=%+v", ok, td)
	}
}

func TestNormalizeQueryDomain(t *testing.T) {
	for _, tc := range []struct {
		in   string
		want string
	}{
		{"Example.COM.", "example.com"},
		{"  sub.example.net  ", "sub.example.net"},
		{"сайт.РФ", "xn--80aswg.xn--p1ai"},
	} {
		got, err := NormalizeQueryDomain(tc.in)
		if err != nil || got != tc.want {
			t.Fatalf("NormalizeQueryDomain(%q) = (%q, %v), want (%q, nil)", tc.in, got, err, tc.want)
		}
	}
	for _, bad := range []string{"", ".", ".example.com", "bad domain", "https://example.com", "*.example.com", "example.com:443", "192.0.2.1", "2001:db8::1"} {
		if got, err := NormalizeQueryDomain(bad); err == nil {
			t.Fatalf("NormalizeQueryDomain(%q) = %q, want error", bad, got)
		}
	}
}

func TestParseStrictRejections(t *testing.T) {
	cases := []struct {
		name    string
		input   string
		wantErr string
	}{
		{"empty", "", "empty input"},
		{"invalid utf8", "\xff\xfe", "UTF-8"},
		{"trailing garbage", `{"version":1,"rules":[]} {}`, "trailing"},
		{"trailing number", `{"version":1,"rules":[]} 1`, "trailing"},
		{"root array", `[]`, `expected "{"`},
		{"missing version", `{"rules":[]}`, "version"},
		{"missing rules", `{"version":1}`, "rules"},
		{"wrong version", `{"version":2,"rules":[]}`, "unsupported version"},
		{"version string", `{"version":"1","rules":[]}`, "expected integer"},
		{"version float", `{"version":1.0,"rules":[]}`, "integer"},
		{"version sci", `{"version":1e0,"rules":[]}`, "integer"},
		{"version negative", `{"version":-1,"rules":[]}`, "integer"},
		{"version null", `{"version":null,"rules":[]}`, "expected integer"},
		{"rules null", `{"version":1,"rules":null}`, `expected "["`},
		{"unknown root field", `{"version":1,"rules":[],"extra":true}`, `unknown field "extra"`},
		{"wrong case root field", `{"Version":1,"rules":[]}`, `unknown field "Version"`},
		{"duplicate root field", `{"version":1,"version":1,"rules":[]}`, `duplicate field "version"`},
		{"unknown rule field", `{"version":1,"rules":[{"domain_suffix":["a.example"],"action":"direct","priority":10}]}`, `unknown field "priority"`},
		{"wrong case rule field", `{"version":1,"rules":[{"domain_suffix":["a.example"],"Action":"direct"}]}`, `unknown field "Action"`},
		{"duplicate rule field", `{"version":1,"rules":[{"domain_suffix":["a.example"],"action":"direct","action":"tunnel"}]}`, `duplicate field "action"`},
		{"missing action", `{"version":1,"rules":[{"domain_suffix":["a.example"]}]}`, `missing required field "action"`},
		{"action null", `{"version":1,"rules":[{"domain_suffix":["a.example"],"action":null}]}`, "expected string"},
		{"action relay rejected", `{"version":1,"rules":[{"domain_suffix":["a.example"],"action":"relay"}]}`, "unsupported action"},
		{"action proxy rejected", `{"version":1,"rules":[{"domain_suffix":["a.example"],"action":"proxy"}]}`, "unsupported action"},
		{"action zapret2 rejected", `{"version":1,"rules":[{"domain_suffix":["a.example"],"action":"zapret2"}]}`, "unsupported action"},
		{"action block rejected", `{"version":1,"rules":[{"domain_suffix":["a.example"],"action":"block"}]}`, "unsupported action"},
		{"action uppercase rejected", `{"version":1,"rules":[{"domain_suffix":["a.example"],"action":"DIRECT"}]}`, "unsupported action"},
		{"no matchers", `{"version":1,"rules":[{"id":"empty","action":"direct"}]}`, "must specify"},
		{"empty arrays only", `{"version":1,"rules":[{"domain_suffix":[],"ip_cidr":[],"action":"direct"}]}`, "must specify"},
		{"null domain_suffix", `{"version":1,"rules":[{"domain_suffix":null,"action":"direct"}]}`, `expected "["`},
		{"null ip_cidr element", `{"version":1,"rules":[{"ip_cidr":[null],"action":"direct"}]}`, "expected string"},
		{"empty id", `{"version":1,"rules":[{"id":"","domain_suffix":["a.example"],"action":"direct"}]}`, "must not be empty"},
		{"bad id char", `{"version":1,"rules":[{"id":"bad id","domain_suffix":["a.example"],"action":"direct"}]}`, "invalid character"},
		{"duplicate id", `{"version":1,"rules":[{"id":"dup","domain_suffix":["a.example"],"action":"direct"},{"id":"dup","domain_suffix":["b.example"],"action":"tunnel"}]}`, "duplicate rule id"},
		{"empty domain", `{"version":1,"rules":[{"domain_suffix":[""],"action":"direct"}]}`, "empty domain"},
		{"star only domain", `{"version":1,"rules":[{"domain_suffix":["*."],"action":"direct"}]}`, "empty domain"},
		{"star without dot", `{"version":1,"rules":[{"domain_suffix":["*example.com"],"action":"direct"}]}`, "invalid domain"},
		{"double dot domain", `{"version":1,"rules":[{"domain_suffix":["a..b.example"],"action":"direct"}]}`, "invalid domain"},
		{"url in domain", `{"version":1,"rules":[{"domain_suffix":["https://example.com"],"action":"direct"}]}`, "invalid domain"},
		{"port in domain", `{"version":1,"rules":[{"domain_suffix":["example.com:443"],"action":"direct"}]}`, "invalid domain"},
		{"ip in domain_suffix", `{"version":1,"rules":[{"domain_suffix":["192.0.2.1"],"action":"direct"}]}`, "IP literal"},
		{"ipv6 in domain_suffix", `{"version":1,"rules":[{"domain_suffix":["2001:db8::1"],"action":"direct"}]}`, "invalid domain"},
		{"empty cidr", `{"version":1,"rules":[{"ip_cidr":[""],"action":"direct"}]}`, "empty CIDR"},
		{"bad cidr", `{"version":1,"rules":[{"ip_cidr":["192.0.2.0/33"],"action":"direct"}]}`, "invalid CIDR"},
		{"bad addr", `{"version":1,"rules":[{"ip_cidr":["not-an-ip"],"action":"direct"}]}`, "invalid address"},
		{"zoned ipv6 addr", `{"version":1,"rules":[{"ip_cidr":["fe80::1%eth0"],"action":"direct"}]}`, "zone"},
		{"zoned ipv6 cidr", `{"version":1,"rules":[{"ip_cidr":["fe80::%eth0/64"],"action":"direct"}]}`, "invalid CIDR"},
		{"mapped ipv6 cidr", `{"version":1,"rules":[{"ip_cidr":["::ffff:192.0.2.0/120"],"action":"direct"}]}`, "IPv4-mapped"},
		{"direct /0 v4", `{"version":1,"rules":[{"ip_cidr":["0.0.0.0/0"],"action":"direct"}]}`, "all traffic direct"},
		{"direct /0 v6", `{"version":1,"rules":[{"ip_cidr":["::/0"],"action":"direct"}]}`, "all traffic direct"},
		{"direct /1 v4", `{"version":1,"rules":[{"ip_cidr":["0.0.0.0/1"],"action":"direct"}]}`, "/8"},
		{"direct /7 v4", `{"version":1,"rules":[{"ip_cidr":["128.0.0.0/7"],"action":"direct"}]}`, "/8"},
		{"direct /1 v6", `{"version":1,"rules":[{"ip_cidr":["8000::/1"],"action":"direct"}]}`, "/16"},
		{"direct /15 v6", `{"version":1,"rules":[{"ip_cidr":["2000::/15"],"action":"direct"}]}`, "/16"},
		{"direct split /1 v4", `{"version":1,"rules":[{"ip_cidr":["0.0.0.0/1","128.0.0.0/1"],"action":"direct"}]}`, "/8"},
		{"direct single-label com", `{"version":1,"rules":[{"domain_suffix":["com"],"action":"direct"}]}`, "single-label"},
		{"direct single-label trailing dot", `{"version":1,"rules":[{"domain_suffix":["com."],"action":"direct"}]}`, "single-label"},
		{"direct single-label wildcard", `{"version":1,"rules":[{"domain_suffix":["*.com"],"action":"direct"}]}`, "single-label"},
		{"direct single-label leading dot", `{"version":1,"rules":[{"domain_suffix":[".net"],"action":"direct"}]}`, "single-label"},
		{"direct single-label idn", `{"version":1,"rules":[{"domain_suffix":["рф"],"action":"direct"}]}`, "single-label"},
		{"direct single-label localhost", `{"version":1,"rules":[{"domain_suffix":["localhost"],"action":"direct"}]}`, "single-label"},
		{"id too long", fmt.Sprintf(`{"version":1,"rules":[{"id":"%s","domain_suffix":["a.example"],"action":"direct"}]}`, strings.Repeat("a", MaxRuleIDBytes+1)), "exceeds limit"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Parse([]byte(tc.input))
			if err == nil {
				t.Fatalf("expected error containing %q, got nil", tc.wantErr)
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("error = %q, want substring %q", err.Error(), tc.wantErr)
			}
		})
	}
}

func TestDirectMinimumPrefixesAndCoverageLimit(t *testing.T) {
	// Boundary prefixes (/8 for IPv4, /16 for IPv6) are allowed on direct rules,
	// and broad prefixes / single-label suffixes remain allowed on tunnel rules.
	okDoc := `{
		"version": 1,
		"rules": [
			{"id": "d", "ip_cidr": ["10.0.0.0/8", "2001:db8::/16"], "action": "direct"},
			{"id": "t", "domain_suffix": ["com"], "ip_cidr": ["0.0.0.0/1", "::/1"], "action": "tunnel"}
		]
	}`
	if _, err := Parse([]byte(okDoc)); err != nil {
		t.Fatalf("boundary direct /8 and /16 or tunnel broad rules rejected: %v", err)
	}

	makeSlash8s := func(start, count int) []string {
		out := make([]string, count)
		for i := 0; i < count; i++ {
			out[i] = fmt.Sprintf("%d.0.0.0/8", start+i)
		}
		return out
	}

	// Exactly half of IPv4 (128 disjoint /8s = 2^31 addresses) is allowed.
	halfDoc, err := json.Marshal(map[string]any{
		"version": 1,
		"rules":   []map[string]any{{"action": "direct", "ip_cidr": makeSlash8s(0, 128)}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Parse(halfDoc); err != nil {
		t.Fatalf("exactly half of IPv4 rejected: %v", err)
	}

	// Half + 1 address (128 /8s plus 128.0.0.1/32) must be rejected.
	overOneDoc, err := json.Marshal(map[string]any{
		"version": 1,
		"rules": []map[string]any{
			{"action": "direct", "ip_cidr": append(makeSlash8s(0, 128), "128.0.0.1/32")},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Parse(overOneDoc); err == nil || !strings.Contains(err.Error(), "half") {
		t.Fatalf("expected coverage limit error for half+1, got %v", err)
	}

	// 129 disjoint /8s split across two direct rules must be rejected.
	splitDoc, err := json.Marshal(map[string]any{
		"version": 1,
		"rules": []map[string]any{
			{"id": "d1", "action": "direct", "ip_cidr": makeSlash8s(0, 65)},
			{"id": "d2", "action": "direct", "ip_cidr": makeSlash8s(65, 64)},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Parse(splitDoc); err == nil || !strings.Contains(err.Error(), "half") {
		t.Fatalf("expected coverage limit error across multiple rules, got %v", err)
	}

	// Overlapping and duplicate prefixes across rules must be deduplicated/merged.
	overlapDoc, err := json.Marshal(map[string]any{
		"version": 1,
		"rules": []map[string]any{
			{"id": "d1", "action": "direct", "ip_cidr": makeSlash8s(0, 100)},
			{"id": "d2", "action": "direct", "ip_cidr": makeSlash8s(0, 100)},
			{"id": "d3", "action": "direct", "ip_cidr": []string{"10.1.0.0/16", "10.2.3.0/24"}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Parse(overlapDoc); err != nil {
		t.Fatalf("overlapping direct prefixes wrongly exceeded coverage limit: %v", err)
	}

	// Tunnel catch-all does not count toward direct coverage.
	mixedDoc, err := json.Marshal(map[string]any{
		"version": 1,
		"rules": []map[string]any{
			{"id": "d", "action": "direct", "ip_cidr": []string{"10.0.0.0/8"}},
			{"id": "t", "action": "tunnel", "ip_cidr": []string{"0.0.0.0/0"}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Parse(mixedDoc); err != nil {
		t.Fatalf("tunnel /0 counted toward direct coverage: %v", err)
	}
}

func TestSizeBounds(t *testing.T) {
	t.Run("max file bytes", func(t *testing.T) {
		oversized := bytes.Repeat([]byte(" "), MaxFileBytes+1)
		if _, err := Parse(oversized); err == nil || !strings.Contains(err.Error(), "exceeds limit") {
			t.Fatalf("Parse oversized: err = %v", err)
		}
		if _, err := ParseReader(bytes.NewReader(oversized)); err == nil || !strings.Contains(err.Error(), "exceeds limit") {
			t.Fatalf("ParseReader oversized: err = %v", err)
		}
		if _, err := ParseReader(nil); err == nil {
			t.Fatalf("ParseReader(nil) succeeded")
		}
		errReader := &failReader{err: errors.New("boom")}
		if _, err := ParseReader(errReader); err == nil || !strings.Contains(err.Error(), "boom") {
			t.Fatalf("ParseReader error: %v", err)
		}
	})

	t.Run("max rules", func(t *testing.T) {
		rules := make([]map[string]any, MaxRules+1)
		for i := range rules {
			rules[i] = map[string]any{"domain_suffix": []string{"a.example"}, "action": "direct"}
		}
		data, err := json.Marshal(map[string]any{"version": 1, "rules": rules})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := Parse(data); err == nil || !strings.Contains(err.Error(), "rule count exceeds limit") {
			t.Fatalf("expected rule count limit error, got %v", err)
		}
	})

	t.Run("max domains per rule", func(t *testing.T) {
		domains := make([]string, MaxDomainsPerRule+1)
		for i := range domains {
			domains[i] = "a.example"
		}
		data, err := json.Marshal(map[string]any{
			"version": 1,
			"rules":   []map[string]any{{"domain_suffix": domains, "action": "direct"}},
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := Parse(data); err == nil || !strings.Contains(err.Error(), "exceeds limit") {
			t.Fatalf("expected domain count limit error, got %v", err)
		}
	})

	t.Run("max cidrs per rule", func(t *testing.T) {
		cidrs := make([]string, MaxCIDRsPerRule+1)
		for i := range cidrs {
			cidrs[i] = "192.0.2.1/32"
		}
		data, err := json.Marshal(map[string]any{
			"version": 1,
			"rules":   []map[string]any{{"ip_cidr": cidrs, "action": "direct"}},
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := Parse(data); err == nil || !strings.Contains(err.Error(), "exceeds limit") {
			t.Fatalf("expected cidr count limit error, got %v", err)
		}
	})

	t.Run("max total matchers across rules", func(t *testing.T) {
		perRule := MaxDomainsPerRule
		ruleCount := MaxTotalMatchers/perRule + 1
		domains := make([]string, perRule)
		for i := range domains {
			domains[i] = "a.example"
		}
		rules := make([]map[string]any, ruleCount)
		for i := range rules {
			rules[i] = map[string]any{"domain_suffix": domains, "action": "direct"}
		}
		data, err := json.Marshal(map[string]any{"version": 1, "rules": rules})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := Parse(data); err == nil || !strings.Contains(err.Error(), "total matcher count exceeds limit") {
			t.Fatalf("expected total matcher limit error, got %v", err)
		}
	})

	t.Run("domain length bound", func(t *testing.T) {
		// 5 labels of 55 chars each = 279 chars > 253.
		label := strings.Repeat("a", 55)
		longDomain := strings.Join([]string{label, label, label, label, label}, ".")
		data := fmt.Sprintf(`{"version":1,"rules":[{"domain_suffix":["%s"],"action":"direct"}]}`, longDomain)
		if _, err := Parse([]byte(data)); err == nil {
			t.Fatalf("expected overlong domain error")
		}
	})
}

func FuzzParse(f *testing.F) {
	f.Add([]byte(`{"version":1,"rules":[]}`))
	f.Add([]byte(`{"version":1,"rules":[{"id":"r1","domain_suffix":["example.com"],"ip_cidr":["192.0.2.0/24"],"action":"direct"}]}`))
	f.Add([]byte(`{"version":1,"rules":[{"ip_cidr":["0.0.0.0/0"],"action":"tunnel"}]}`))
	f.Add([]byte(`{"version":1,"rules":[{"extra":1,"action":"direct"}]}`))
	f.Fuzz(func(_ *testing.T, data []byte) {
		rs, err := Parse(data)
		if err != nil {
			return
		}
		_, _ = rs.Match(Target{Domain: "sub.example.com", Addr: netip.MustParseAddr("192.0.2.42")})
	})
}

type failReader struct{ err error }

func (f *failReader) Read([]byte) (int, error) { return 0, f.err }

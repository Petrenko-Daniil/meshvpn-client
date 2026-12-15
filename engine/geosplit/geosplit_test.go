package geosplit

import (
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestParseCIDRs(t *testing.T) {
	got, err := ParseCIDRs(strings.NewReader(`# comment
192.0.2.7/24   # masked to the network
198.51.100.1
192.0.2.0/24
2001:db8::/32

::ffff:203.0.113.9
`))
	if err != nil {
		t.Fatal(err)
	}
	want := []netip.Prefix{
		netip.MustParsePrefix("192.0.2.0/24"),
		netip.MustParsePrefix("198.51.100.1/32"),
		netip.MustParsePrefix("203.0.113.9/32"),
		netip.MustParsePrefix("2001:db8::/32"),
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for _, bad := range []string{"0.0.0.0/0", "::/0", "192.0.2.0/33", "example.ru", "192.0.2"} {
		if _, err := ParseCIDRs(strings.NewReader(bad)); err == nil {
			t.Errorf("%q: want error", bad)
		}
	}
}

func TestParseDomains(t *testing.T) {
	got, err := ParseDomains(strings.NewReader("RU\n.su\n*.Example.COM.\nрф\nпример.рф # idn\nru\n"))
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"example.com", "ru", "su", "xn--e1afmkfd.xn--p1ai", "xn--p1ai"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for _, bad := range []string{"exa mple.ru", "http://x.ru", "a..b", "-bad-.ru"} {
		if _, err := ParseDomains(strings.NewReader(bad)); err == nil {
			t.Errorf("%q: want error", bad)
		}
	}
}

func TestDefaults(t *testing.T) {
	l, err := Load("")
	if err != nil {
		t.Fatal(err)
	}
	if l.CIDRSource != "default" || l.DomainSource != "default" {
		t.Fatalf("sources %q %q", l.CIDRSource, l.DomainSource)
	}
	if len(l.IPv4()) < 1000 {
		t.Fatalf("only %d default prefixes", len(l.IPv4()))
	}
	for _, d := range []string{"ru", "su", "xn--p1ai"} {
		if !contains(l.Domains, d) {
			t.Errorf("default domains miss %q", d)
		}
	}
	// A documentation address must never be in the shipped list.
	for _, p := range l.CIDRs {
		if p.Contains(netip.MustParseAddr("192.0.2.1")) || p.Contains(netip.MustParseAddr("1.1.1.1")) {
			t.Errorf("default list contains %v", p)
		}
	}
}

func contains(s []string, v string) bool {
	for _, x := range s {
		if x == v {
			return true
		}
	}
	return false
}

func TestLoadOverride(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, CIDRFile), []byte("198.51.100.0/24\n2001:db8::/48\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	l, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	if l.CIDRSource != filepath.Join(dir, CIDRFile) || l.DomainSource != "default" {
		t.Fatalf("sources %q %q", l.CIDRSource, l.DomainSource)
	}
	if len(l.CIDRs) != 2 || len(l.IPv4()) != 1 {
		t.Fatalf("cidrs %v", l.CIDRs)
	}
	if err := os.WriteFile(filepath.Join(dir, DomainFile), []byte("bad domain\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(dir); err == nil || !strings.Contains(err.Error(), DomainFile) {
		t.Fatalf("broken override: %v", err)
	}
}

// TestRuleSetsGolden pins the rule-set JSON the engine reads.
func TestRuleSetsGolden(t *testing.T) {
	l := Lists{
		CIDRs:   []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24"), netip.MustParsePrefix("2001:db8::/32")},
		Domains: []string{"ru", "xn--p1ai"},
	}
	dir := t.TempDir()
	ipPath, domPath, err := WriteRuleSets(dir, l, false)
	if err != nil {
		t.Fatal(err)
	}
	for path, want := range map[string]string{
		ipPath:  `{"rules":[{"ip_cidr":["198.51.100.0/24"]}],"version":3}`,
		domPath: `{"rules":[{"domain_suffix":["ru","xn--p1ai"]}],"version":3}`,
	} {
		b, err := os.ReadFile(path) //nolint:gosec // test temp dir
		if err != nil {
			t.Fatal(err)
		}
		if string(b) != want {
			t.Errorf("%s:\n got %s\nwant %s", filepath.Base(path), b, want)
		}
	}
	empty, _, err := Lists{Domains: []string{"ru"}}.RuleSets(false)
	if err != nil || string(empty) != `{"rules":[],"version":3}` {
		t.Fatalf("empty ip rule set: %s %v", empty, err)
	}
	ents, _ := os.ReadDir(dir)
	if len(ents) != 2 {
		t.Fatalf("leftover temp files: %v", ents)
	}
}

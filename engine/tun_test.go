package engine_test

import (
	"encoding/json"
	"net/netip"
	"os"
	"testing"

	"github.com/sagernet/sing-box/option"
	sjson "github.com/sagernet/sing/common/json"

	"meshvpn.local/client/engine"
	"meshvpn.local/client/engine/geosplit"
	"meshvpn.local/core/path"
)

// TestTUNConfig builds (but does not start: that needs root) a box with the
// TUN inbound, which checks that the generated options parse.
func TestTUNConfig(t *testing.T) {
	resolver := func(path.PathSpec) ([]json.RawMessage, error) { return nil, nil }
	good := engine.TUNConfig{Name: "mvtun0", Address: netip.MustParsePrefix("198.18.0.1/29"), DNSServer: "1.1.1.1", IPv4Only: true}
	eng, err := engine.New(engine.Config{Decider: &switchDecider{}, Resolver: resolver, TUN: &good})
	if err != nil {
		t.Fatal(err)
	}
	if eng.ProxyAddr() != "" {
		t.Fatalf("TUN mode opened a proxy inbound at %s", eng.ProxyAddr())
	}
	if err := eng.Shutdown(); err != nil {
		t.Fatal(err)
	}
	for i, bad := range []engine.TUNConfig{
		{Address: good.Address, DNSServer: "1.1.1.1"},
		{Name: "mvtun0", Address: netip.MustParsePrefix("198.18.0.1/31"), DNSServer: "1.1.1.1"},
		{Name: "mvtun0", Address: netip.MustParsePrefix("2001:db8::1/64"), DNSServer: "1.1.1.1"},
		{Name: "mvtun0", Address: good.Address},
	} {
		if _, err := engine.New(engine.Config{Decider: &switchDecider{}, Resolver: resolver, TUN: &bad}); err == nil {
			t.Errorf("case %d: want error", i)
		}
	}
}

// TestTUNGeoSplit builds a box with geo-split from the shipped lists and
// checks that sing-box accepts the rendered rule-set files.
func TestTUNGeoSplit(t *testing.T) {
	lists, err := geosplit.Load("")
	if err != nil {
		t.Fatal(err)
	}
	ipPath, domPath, err := geosplit.WriteRuleSets(t.TempDir(), lists, false)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{ipPath, domPath} {
		b, err := os.ReadFile(p) //nolint:gosec // test temp dir
		if err != nil {
			t.Fatal(err)
		}
		rs, err := sjson.UnmarshalExtended[option.PlainRuleSetCompat](b)
		if err != nil {
			t.Fatalf("%s: %v", p, err)
		}
		if len(rs.Options.Rules) != 1 {
			t.Fatalf("%s: %d rules", p, len(rs.Options.Rules))
		}
	}
	resolver := func(path.PathSpec) ([]json.RawMessage, error) { return nil, nil }
	geo := &engine.GeoSplitConfig{IPRuleSet: ipPath, DomainRuleSet: domPath, DirectMark: 0x4d57, DomesticDNS: netip.MustParseAddr("198.51.100.53")}
	tun := engine.TUNConfig{Name: "mvtun0", Address: netip.MustParsePrefix("198.18.0.1/29"), DNSServer: "1.1.1.1", IPv4Only: true, GeoSplit: geo}
	eng, err := engine.New(engine.Config{Decider: &switchDecider{}, Resolver: resolver, TUN: &tun})
	if err != nil {
		t.Fatal(err)
	}
	if err := eng.Shutdown(); err != nil {
		t.Fatal(err)
	}
	for i, bad := range []engine.GeoSplitConfig{
		{DomainRuleSet: domPath, DirectMark: 1, DomesticDNS: geo.DomesticDNS},
		{IPRuleSet: ipPath, DomainRuleSet: domPath, DomesticDNS: geo.DomesticDNS},
		{IPRuleSet: ipPath, DomainRuleSet: domPath, DirectMark: 1},
	} {
		tun.GeoSplit = &bad
		if _, err := engine.New(engine.Config{Decider: &switchDecider{}, Resolver: resolver, TUN: &tun}); err == nil {
			t.Errorf("case %d: want error", i)
		}
	}
}

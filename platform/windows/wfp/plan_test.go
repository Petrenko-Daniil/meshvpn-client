package wfp

import (
	"flag"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

var update = flag.Bool("update", false, "rewrite golden files")

func golden(t *testing.T, name, got string) {
	t.Helper()
	p := filepath.Join("testdata", name)
	if *update {
		if err := os.WriteFile(p, []byte(got), 0o600); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(p) //nolint:gosec // fixed testdata path
	if err != nil {
		t.Fatalf("%v (run with -update)", err)
	}
	if got != string(want) {
		t.Errorf("%s mismatch (run with -update)\n--- got ---\n%s\n--- want ---\n%s", name, got, want)
	}
}

const app = `C:\Program Files\MeshVPN\meshvpn.exe`

func base() Config {
	return Config{
		App: app,
		Endpoints: []Endpoint{
			{Addr: netip.MustParseAddr("198.51.100.20"), Port: 443, Proto: "udp"},
			{Addr: netip.MustParseAddr("192.0.2.10"), Port: 443, Proto: "tcp"},
			{Addr: netip.MustParseAddr("192.0.2.10"), Port: 443, Proto: "tcp"}, // duplicate
		},
		LAN:            []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24"), netip.MustParsePrefix("fe80::/10")},
		InboundReplies: true,
	}
}

func TestPlanGolden(t *testing.T) {
	locked := base()
	attached := base()
	attached.TUNLUID = 0x6000000001234
	strict := attached
	strict.InboundReplies = false
	strict.LAN = nil
	v6 := attached
	v6.IPv6Tunnel = true
	v6.Endpoints = append(v6.Endpoints, Endpoint{Addr: netip.MustParseAddr("2001:db8::1"), Port: 8443, Proto: "tcp"})
	for name, c := range map[string]Config{
		"lock.txt": locked, "attach.txt": attached, "strict.txt": strict, "ipv6_tunnel.txt": v6,
	} {
		fs, err := Plan(c)
		if err != nil {
			t.Fatal(err)
		}
		golden(t, name, Render(fs))
	}
}

// TestPlanInvariants checks the properties the kill switch relies on,
// independently of the golden text.
func TestPlanInvariants(t *testing.T) {
	for _, c := range []Config{base(), func() Config { c := base(); c.TUNLUID = 7; c.IPv6Tunnel = true; return c }()} {
		fs, err := Plan(c)
		if err != nil {
			t.Fatal(err)
		}
		blockAll := map[Layer]bool{}
		for i, f := range fs {
			if i > 0 && f.Weight > fs[i-1].Weight {
				t.Errorf("filter %d (%s) out of weight order", i, f)
			}
			if f.Action == Block && len(f.Conditions) == 0 {
				blockAll[f.Layer] = true
			}
			if f.Action == Permit && f.Weight > WeightDNSBlock && f.Weight != WeightLoopback && f.Weight != WeightTUN {
				// Only endpoint permits may outrank the DNS block, and
				// they must name the app, the address and the port.
				var app, addr, port bool
				for _, cond := range f.Conditions {
					app = app || cond.Field == FieldAppID
					addr = addr || (cond.Field == FieldRemoteAddr && cond.Prefix.IsSingleIP())
					port = port || cond.Field == FieldRemotePort
				}
				if !app || !addr || !port {
					t.Errorf("broad permit above the DNS block: %s", f)
				}
			}
			if f.Action == Permit && f.Layer.V6() && !c.IPv6Tunnel && f.Weight != WeightLoopback && f.Weight != WeightLink {
				t.Errorf("IPv6 permit under the IPv6 block: %s", f)
			}
		}
		if !blockAll[ConnectV4] || !blockAll[ConnectV6] || !blockAll[RecvAcceptV6] != c.IPv6Tunnel {
			t.Errorf("block-all filters: %v", blockAll)
		}
	}
}

func TestPlanRejects(t *testing.T) {
	if _, err := Plan(Config{}); err == nil {
		t.Fatal("empty app accepted")
	}
	c := base()
	c.Endpoints = append(c.Endpoints, Endpoint{Addr: netip.MustParseAddr("192.0.2.1"), Port: 1, Proto: "sctp"})
	if _, err := Plan(c); err == nil || !strings.Contains(err.Error(), "sctp") {
		t.Fatalf("bad proto: %v", err)
	}
}

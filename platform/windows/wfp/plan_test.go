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

const (
	app        = `C:\Program Files\MeshVPN\meshvpn.exe`
	monitorApp = `C:\Program Files\MeshMon\meshmon.exe`
)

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
	monitor := attached
	monitor.MonitorApp = monitorApp
	for name, c := range map[string]Config{
		"lock.txt": locked, "attach.txt": attached, "strict.txt": strict, "ipv6_tunnel.txt": v6,
		"monitor.txt": monitor,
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
	withMonitor := func(c Config) Config { c.MonitorApp = monitorApp; return c }
	tunnel := func() Config { c := base(); c.TUNLUID = 7; c.IPv6Tunnel = true; return c }()
	for _, c := range []Config{base(), tunnel, withMonitor(base()), withMonitor(tunnel)} {
		fs, err := Plan(c)
		if err != nil {
			t.Fatal(err)
		}
		blockAll := map[Layer]bool{}
		for i, f := range fs {
			if f.Weight > MaxFilterWeight {
				t.Errorf("filter %d (%s) weight %d exceeds MaxFilterWeight %d", i, f, f.Weight, MaxFilterWeight)
			}
			if i > 0 && f.Weight > fs[i-1].Weight {
				t.Errorf("filter %d (%s) out of weight order", i, f)
			}
			if f.Action == Block && len(f.Conditions) == 0 {
				blockAll[f.Layer] = true
			}
			if f.Weight == WeightMonitor {
				// The monitor permit names exactly the monitor app and
				// exists only when configured.
				if c.MonitorApp == "" || f.Action != Permit || len(f.Conditions) != 1 ||
					f.Conditions[0].Field != FieldAppID || f.Conditions[0].App != c.MonitorApp {
					t.Errorf("unexpected monitor filter: %s", f)
				}
				continue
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

// TestPlanMonitor checks the opt-in monitor permit: absent by default; when
// set, one permit per layer, above every block, added with the kill switch
// filters in the same plan.
func TestPlanMonitor(t *testing.T) {
	plain, err := Plan(base())
	if err != nil {
		t.Fatal(err)
	}
	c := base()
	c.MonitorApp = monitorApp
	fs, err := Plan(c)
	if err != nil {
		t.Fatal(err)
	}
	if len(fs) != len(plain)+4 {
		t.Fatalf("want 4 extra filters, got %d -> %d", len(plain), len(fs))
	}
	layers := map[Layer]bool{}
	for _, f := range fs {
		if f.Name != "monitor" {
			continue
		}
		layers[f.Layer] = true
		for _, g := range fs {
			if g.Action == Block && g.Layer == f.Layer && g.Weight >= f.Weight {
				t.Errorf("block %s not below the monitor permit", g)
			}
		}
	}
	if len(layers) != 4 {
		t.Errorf("monitor permit layers: %v", layers)
	}
	for _, f := range plain {
		if f.Name == "monitor" {
			t.Fatalf("monitor filter without MonitorApp: %s", f)
		}
	}
	for _, bad := range []string{`meshmon.exe`, `Program Files\meshmon.exe`, `C:meshmon.exe`, `/usr/bin/meshmon`, strings.ToUpper(app)} {
		c.MonitorApp = bad
		if _, err := Plan(c); err == nil {
			t.Errorf("MonitorApp %q accepted", bad)
		}
	}
	for _, ok := range []string{`D:/tools/meshmon.exe`, `\\?\C:\meshmon.exe`, `\\host\share\meshmon.exe`} {
		c.MonitorApp = ok
		if _, err := Plan(c); err != nil {
			t.Errorf("MonitorApp %q rejected: %v", ok, err)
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
	c = base()
	c.LAN = []netip.Prefix{{}}
	if _, err := Plan(c); err == nil {
		t.Fatal("invalid LAN prefix accepted")
	}
	c = base()
	c.LAN = []netip.Prefix{netip.MustParsePrefix("::ffff:192.168.1.0/80")}
	if _, err := Plan(c); err == nil {
		t.Fatal("IPv4-mapped LAN prefix shorter than /96 accepted")
	}
	c = base()
	c.LAN = []netip.Prefix{netip.MustParsePrefix("::ffff:192.168.1.0/120")}
	fs, err := Plan(c)
	if err != nil {
		t.Fatalf("IPv4-mapped /120 LAN prefix rejected: %v", err)
	}
	want := netip.MustParsePrefix("192.168.1.0/24")
	found := false
	for _, f := range fs {
		if f.Name == "lan" {
			for _, cond := range f.Conditions {
				if cond.Field == FieldRemoteAddr && cond.Prefix == want {
					found = true
				}
			}
		}
	}
	if !found {
		t.Fatalf("expected IPv4-mapped /120 LAN prefix normalized to %s, got:\n%s", want, Render(fs))
	}
	for _, addr := range []string{"0.0.0.0", "::", "::ffff:0.0.0.0"} {
		c = base()
		c.Endpoints = []Endpoint{{Addr: netip.MustParseAddr(addr), Port: 443, Proto: "tcp"}}
		if _, err := Plan(c); err == nil {
			t.Errorf("unspecified endpoint %s accepted", addr)
		}
	}
}

func TestPlanNormalizesEndpointsAndLAN(t *testing.T) {
	c := Config{
		App:        app,
		IPv6Tunnel: true,
		Endpoints: []Endpoint{
			{Addr: netip.MustParseAddr("192.0.2.10"), Port: 443, Proto: "tcp"},
			{Addr: netip.MustParseAddr("::ffff:192.0.2.10"), Port: 443, Proto: "tcp"},
			{Addr: netip.MustParseAddr("fe80::1%eth0"), Port: 8443, Proto: "udp"},
			{Addr: netip.MustParseAddr("fe80::1"), Port: 8443, Proto: "udp"},
		},
		LAN: []netip.Prefix{
			netip.MustParsePrefix("192.168.1.128/25"),
			netip.MustParsePrefix("192.168.1.5/24"),
			netip.MustParsePrefix("::ffff:192.168.1.0/120"),
			netip.MustParsePrefix("10.0.0.0/8"),
			netip.MustParsePrefix("fd00:1::/48"),
			netip.MustParsePrefix("fd00::/16"),
		},
	}
	fs, err := Plan(c)
	if err != nil {
		t.Fatalf("Plan: %v", err)
	}
	var epCount int
	for _, f := range fs {
		if strings.HasPrefix(f.Name, "endpoint ") {
			epCount++
			if strings.Contains(f.Name, "%") {
				t.Errorf("zone leaked into endpoint filter name: %s", f.Name)
			}
		}
		if f.Name == "lan" && f.Layer == ConnectV4 {
			if len(f.Conditions) != 2 ||
				f.Conditions[0].Prefix != netip.MustParsePrefix("10.0.0.0/8") ||
				f.Conditions[1].Prefix != netip.MustParsePrefix("192.168.1.0/24") {
				t.Errorf("unexpected v4 LAN conditions: %v", f.Conditions)
			}
		}
		if f.Name == "lan" && f.Layer == ConnectV6 {
			if len(f.Conditions) != 1 || f.Conditions[0].Prefix != netip.MustParsePrefix("fd00::/16") {
				t.Errorf("unexpected v6 LAN conditions: %v", f.Conditions)
			}
		}
	}
	if epCount != 2 {
		t.Fatalf("endpoint filter count = %d, want 2:\n%s", epCount, Render(fs))
	}
}

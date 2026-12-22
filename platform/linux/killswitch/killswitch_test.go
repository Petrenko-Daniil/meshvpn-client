//go:build linux && !android

package killswitch

import (
	"context"
	"errors"
	"flag"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"meshvpn.local/client/platform/linux/sysexec"
)

var update = flag.Bool("update", false, "rewrite golden files")

func ep(s string, p Proto) Endpoint {
	ap := netip.MustParseAddrPort(s)
	return Endpoint{Addr: ap.Addr(), Port: ap.Port(), Proto: p}
}

func golden(t *testing.T, name, got string) {
	t.Helper()
	path := filepath.Join("testdata", name)
	if *update {
		if err := os.WriteFile(path, []byte(got), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(path) //nolint:gosec // test fixture path
	if err != nil {
		t.Fatalf("%v (run with -update)", err)
	}
	if got != string(want) {
		t.Errorf("%s mismatch (run with -update)\n--- got ---\n%s\n--- want ---\n%s", name, got, want)
	}
}

func TestRenderGolden(t *testing.T) {
	cases := map[string]Config{
		"block_v6.nft": {
			TUN:  "mvtun0",
			Mark: 0x4d56,
			Endpoints: []Endpoint{
				ep("198.51.100.7:443", TCP),
				ep("192.0.2.10:443", UDP),
				ep("[2001:db8::10]:8443", TCP),
				ep("192.0.2.10:443", UDP), // duplicate: dropped
			},
		},
		"tunnel_v6_lan.nft": {
			Table:     "meshvpn_ks_test",
			TUN:       "mvtun0",
			Mark:      0x4d56,
			Endpoints: []Endpoint{ep("192.0.2.10:443", UDP)},
			AllowLAN:  true,
			IPv6:      IPv6Tunnel,
		},
		"empty.nft": {TUN: "mvtun0"},
		"up.nft": {
			TUN:                 "mvtun0",
			Mark:                0x4d56,
			Endpoints:           []Endpoint{ep("192.0.2.10:443", TCP), ep("192.0.2.10:8443", UDP)},
			AllowLAN:            true,
			LAN:                 []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")},
			AllowInboundReplies: true,
			DNSRedirect:         netip.MustParseAddr("198.18.0.3"),
		},
		"up_geo.nft": {
			TUN:                 "mvtun0",
			Mark:                0x4d56,
			Endpoints:           []Endpoint{ep("192.0.2.10:443", TCP)},
			AllowInboundReplies: true,
			DNSRedirect:         netip.MustParseAddr("198.18.0.3"),
			DirectMark:          0x4d57,
			DirectDNS:           netip.MustParseAddr("198.51.100.53"),
		},
		"up_monitor.nft": {
			TUN:                 "mvtun0",
			Mark:                0x4d56,
			Endpoints:           []Endpoint{ep("192.0.2.10:443", TCP)},
			AllowInboundReplies: true,
			DNSRedirect:         netip.MustParseAddr("198.18.0.3"),
			DirectMark:          0x4d57,
			DirectDNS:           netip.MustParseAddr("198.51.100.53"),
			MonitorMark:         0x4d58,
		},
		"geo_no_dns.nft": {
			TUN:        "mvtun0",
			Mark:       0x4d56,
			DirectMark: 0x4d57,
		},
	}
	for name, cfg := range cases {
		t.Run(name, func(t *testing.T) {
			got, err := Render(cfg)
			if err != nil {
				t.Fatal(err)
			}
			golden(t, name, got)
		})
	}
}

func TestRenderDeterministic(t *testing.T) {
	a := Config{TUN: "t0", Endpoints: []Endpoint{ep("192.0.2.1:1", TCP), ep("192.0.2.2:2", UDP)}}
	b := Config{TUN: "t0", Endpoints: []Endpoint{ep("192.0.2.2:2", UDP), ep("192.0.2.1:1", TCP)}}
	ra, _ := Render(a)
	rb, _ := Render(b)
	if ra != rb {
		t.Fatal("render depends on endpoint order")
	}
}

func TestRenderInvariants(t *testing.T) {
	for _, mode := range []IPv6Mode{IPv6Block, IPv6Tunnel} {
		for _, lan := range []bool{false, true} {
			s, err := Render(Config{TUN: "mvtun0", Mark: 1, AllowLAN: lan, IPv6: mode})
			if err != nil {
				t.Fatal(err)
			}
			// Fail-closed: both egress hooks default to drop and end with
			// a counted drop.
			if strings.Count(s, "policy drop;") != 2 {
				t.Errorf("want two drop policies:\n%s", s)
			}
			if strings.Count(s, "counter name \"leaked\" drop") != 2 {
				t.Errorf("want final counted drop in both chains:\n%s", s)
			}
			// DNS block must come before the LAN accept.
			if lan && strings.Index(s, "dport { 53, 853 }") > strings.Index(s, "@lan4 accept") {
				t.Errorf("DNS block after LAN accept:\n%s", s)
			}
			if mode == IPv6Block && strings.Index(s, "meta nfproto ipv6") > strings.Index(s, "oifname \"mvtun0\" accept") {
				t.Errorf("IPv6 block after TUN accept:\n%s", s)
			}
			if mode == IPv6Tunnel && strings.Contains(s, "meta nfproto ipv6") {
				t.Errorf("IPv6 blocked in tunnel mode:\n%s", s)
			}
		}
	}
	// Geo-split: the direct exemption is IPv4 only and comes after the
	// direct DNS block, so it never lets DNS or IPv6 out.
	s, err := Render(Config{TUN: "mvtun0", Mark: 1, DirectMark: 2, DirectDNS: netip.MustParseAddr("192.0.2.53")})
	if err != nil {
		t.Fatal(err)
	}
	accept := strings.Index(s, "meta mark 0x00000002 meta nfproto ipv4 counter name \"geo_direct\" accept")
	if accept < 0 || strings.Count(s, "meta mark 0x00000002 meta nfproto") != 1 {
		t.Fatalf("direct accept missing or not IPv4-only:\n%s", s)
	}
	for _, block := range []string{"th dport 853 counter", "th dport 53 ip daddr != 192.0.2.53 counter"} {
		if i := strings.Index(s, block); i < 0 || i > accept {
			t.Errorf("%q missing or after the direct accept:\n%s", block, s)
		}
	}
}

// TestRenderMonitorMark checks the opt-in monitor exemption: absent by
// default, and when set it is accepted before every drop of the output
// chain (DNS and IPv6 blocks included), skips the DNS redirect, and never
// appears in the forward chain.
func TestRenderMonitorMark(t *testing.T) {
	base := Config{TUN: "mvtun0", Mark: 1, DirectMark: 2, DNSRedirect: netip.MustParseAddr("198.18.0.3")}
	off, err := Render(base)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(off, CounterMonitor) || strings.Contains(off, "0x00000003") {
		t.Fatalf("monitor rule rendered without MonitorMark:\n%s", off)
	}
	on := base
	on.MonitorMark = 3
	s, err := Render(on)
	if err != nil {
		t.Fatal(err)
	}
	accept := `meta mark 0x00000003 counter name "monitor_bypass" accept`
	if strings.Count(s, accept) != 1 {
		t.Fatalf("want exactly one monitor accept:\n%s", s)
	}
	output := s[strings.Index(s, "chain output {"):strings.Index(s, "chain forward {")]
	ai := strings.Index(output, accept)
	if ai < 0 {
		t.Fatalf("monitor accept not in the output chain:\n%s", s)
	}
	for _, line := range strings.Split(output, "\n") {
		if strings.HasSuffix(line, " drop") && strings.Index(output, line) < ai {
			t.Errorf("drop %q before the monitor accept", line)
		}
	}
	forward := s[strings.Index(s, "chain forward {"):]
	forward = forward[:strings.Index(forward, "\t}")]
	if strings.Contains(forward, "0x00000003") {
		t.Errorf("monitor mark in the forward chain:\n%s", forward)
	}
	if !strings.Contains(s[strings.Index(s, "chain dns_redirect {"):], "meta mark 0x00000003 accept") {
		t.Errorf("monitor packets are DNS-redirected:\n%s", s)
	}
}

func TestRenderBoot(t *testing.T) {
	cfg := Config{
		Table:               "meshvpn_boot",
		TUN:                 "mvtun0",
		Mark:                0x4d56,
		Endpoints:           []Endpoint{ep("192.0.2.10:443", TCP), ep("[2001:db8::1]:8443", UDP)},
		AllowLAN:            true,
		LAN:                 []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")},
		IPv6:                IPv6Tunnel,
		AllowInboundReplies: true,
		DNSRedirect:         netip.MustParseAddr("198.18.0.3"),
		DirectMark:          0x4d57,
		DirectDNS:           netip.MustParseAddr("198.51.100.53"),
		MonitorMark:         0x4d58,
	}
	s, err := RenderBoot(cfg)
	if err != nil {
		t.Fatalf("RenderBoot: %v", err)
	}
	for _, want := range []string{
		"table inet meshvpn_boot\n",
		"delete table inet meshvpn_boot\n",
		"table inet meshvpn_boot {",
		"policy drop;",
		`oifname "lo" accept`,
		"udp sport 68 udp dport 67 accept",
		"meta nfproto ipv6 counter name \"ipv6_blocked\" drop",
		`meta l4proto { tcp, udp } th dport { 53, 853 } counter name "dns_blocked" drop`,
		`counter name "leaked" drop`,
	} {
		if !strings.Contains(s, want) {
			t.Errorf("RenderBoot missing %q:\n%s", want, s)
		}
	}
	for _, forbid := range []string{
		"192.0.2.10",
		"2001:db8::1",
		"192.168.1.0/24",
		"lan4",
		"dns_redirect",
		"0x00004d56",
		"0x00004d57",
		"0x00004d58",
		"ct direction reply",
	} {
		if strings.Contains(s, forbid) {
			t.Errorf("RenderBoot must not contain %q:\n%s", forbid, s)
		}
	}
}

func TestRenderRejectsBadInput(t *testing.T) {
	bad := []Config{
		{TUN: ""},
		{TUN: "tun\"; flush ruleset"},
		{TUN: "averyveryverylongname"},
		{TUN: "t0", Table: "bad name"},
		{TUN: "t0", Endpoints: []Endpoint{{Addr: netip.MustParseAddr("192.0.2.1"), Port: 0, Proto: TCP}}},
		{TUN: "t0", Endpoints: []Endpoint{{Addr: netip.MustParseAddr("192.0.2.1"), Port: 1, Proto: "sctp"}}},
		{TUN: "t0", Endpoints: []Endpoint{{Port: 1, Proto: TCP}}},
		{TUN: "t0", Endpoints: []Endpoint{{Addr: netip.IPv4Unspecified(), Port: 1, Proto: TCP}}},
		{TUN: "t0", IPv6: 7},
		{TUN: "t0", DNSRedirect: netip.MustParseAddr("2001:db8::53")},
		{TUN: "t0", DNSRedirect: netip.IPv4Unspecified()},
		{TUN: "t0", Mark: 7, DirectMark: 7},
		{TUN: "t0", DirectDNS: netip.MustParseAddr("198.51.100.53")},
		{TUN: "t0", DirectMark: 8, DirectDNS: netip.MustParseAddr("2001:db8::53")},
		{TUN: "t0", Mark: 7, MonitorMark: 7},
		{TUN: "t0", Mark: 7, DirectMark: 8, MonitorMark: 8},
	}
	for i, c := range bad {
		if _, err := Render(c); err == nil {
			t.Errorf("case %d: want error", i)
		}
	}
}

func TestRenderUpdateGolden(t *testing.T) {
	s, err := RenderUpdate("", []Endpoint{ep("[2001:db8::1]:443", TCP), ep("192.0.2.20:8443", TCP), ep("192.0.2.10:443", UDP)})
	if err != nil {
		t.Fatal(err)
	}
	golden(t, "update.nft", s)
	empty, err := RenderUpdate("", nil)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(empty, "add element") {
		t.Errorf("empty update adds elements:\n%s", empty)
	}
}

func TestIPv6ModeFor(t *testing.T) {
	if IPv6ModeFor(false) != IPv6Block || IPv6ModeFor(true) != IPv6Tunnel {
		t.Fatal("wrong IPv6 policy")
	}
}

func TestApplyUpdateRemoveWithFakeRunner(t *testing.T) {
	ctx := context.Background()
	installed := false
	f := &sysexec.Fake{Respond: func(c sysexec.Call) (string, error) {
		switch c.String() {
		case "nft -f -":
			if strings.Contains(c.Stdin, "chain output") {
				installed = true
			}
		case "nft list table inet meshvpn_client":
			if !installed {
				return "", &sysexec.ExitError{Cmd: "nft", Code: 1, Stderr: "Error: No such file or directory\nlist table inet meshvpn_client\n"}
			}
		case "nft delete table inet meshvpn_client":
			installed = false
		}
		return "", nil
	}}
	k := KillSwitch{Runner: f}
	if err := k.Remove(ctx, ""); err != nil { // absent: no-op
		t.Fatal(err)
	}
	if err := k.Apply(ctx, Config{TUN: "mvtun0", Mark: 7}); err != nil {
		t.Fatal(err)
	}
	if ok, err := k.Installed(ctx, ""); err != nil || !ok {
		t.Fatalf("installed=%v err=%v", ok, err)
	}
	if err := k.Update(ctx, "", []Endpoint{ep("192.0.2.10:443", UDP)}); err != nil {
		t.Fatal(err)
	}
	if err := k.Remove(ctx, ""); err != nil {
		t.Fatal(err)
	}
	want := []string{
		"nft list table inet meshvpn_client",
		"nft -f -",
		"nft list table inet meshvpn_client",
		"nft -f -",
		"nft list table inet meshvpn_client",
		"nft delete table inet meshvpn_client",
	}
	if got := f.Lines(); strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("calls:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	if !strings.Contains(f.Calls[3].Stdin, "flush set inet meshvpn_client endpoints4") {
		t.Errorf("update script: %s", f.Calls[3].Stdin)
	}
}

func TestInstalledAndRemoveSurfaceNonAbsentErrors(t *testing.T) {
	ctx := context.Background()
	for name, listErr := range map[string]*sysexec.ExitError{
		"perm":  {Cmd: "nft", Code: 1, Stderr: "Error: cache initialization failed: Operation not permitted\n"},
		"empty": {Cmd: "nft", Code: 1},
	} {
		t.Run(name, func(t *testing.T) {
			f := &sysexec.Fake{Respond: func(sysexec.Call) (string, error) {
				return "", listErr
			}}
			k := KillSwitch{Runner: f}
			if ok, err := k.Installed(ctx, ""); ok || !errors.Is(err, listErr) {
				t.Fatalf("Installed() = (%v, %v), want (false, %v)", ok, err, listErr)
			}
			if err := k.Remove(ctx, ""); !errors.Is(err, listErr) {
				t.Fatalf("Remove() = %v, want %v", err, listErr)
			}
		})
	}
}

func TestRemoveToleratesConcurrentDisappear(t *testing.T) {
	ctx := context.Background()
	for name, stderr := range map[string]string{
		"enoent":          "Error: No such file or directory\n",
		"table_not_exist": "Error: table 'meshvpn_client' does not exist\n",
	} {
		t.Run(name, func(t *testing.T) {
			absent := &sysexec.ExitError{Cmd: "nft", Code: 1, Stderr: stderr}
			f := &sysexec.Fake{Respond: func(c sysexec.Call) (string, error) {
				if c.String() == "nft delete table inet meshvpn_client" {
					return "", absent
				}
				return "", nil
			}}
			if err := (KillSwitch{Runner: f}).Remove(ctx, ""); err != nil {
				t.Fatalf("concurrent disappear treated as error: %v", err)
			}
		})
	}

	permErr := &sysexec.ExitError{Cmd: "nft", Code: 1, Stderr: "Error: Operation not permitted\n"}
	f := &sysexec.Fake{Respond: func(c sysexec.Call) (string, error) {
		if c.String() == "nft delete table inet meshvpn_client" {
			return "", permErr
		}
		return "", nil
	}}
	if err := (KillSwitch{Runner: f}).Remove(ctx, ""); !errors.Is(err, permErr) {
		t.Fatalf("want delete error %v, got %v", permErr, err)
	}
}

func TestParseCounters(t *testing.T) {
	js := `{"nftables": [{"metainfo": {"version": "1.1.7"}}, {"counter": {"family": "inet", "name": "leaked", "table": "t", "handle": 2, "packets": 3, "bytes": 84}}]}`
	m, err := ParseCounters(js)
	if err != nil {
		t.Fatal(err)
	}
	if m["leaked"] != 3 {
		t.Fatalf("got %v", m)
	}
}

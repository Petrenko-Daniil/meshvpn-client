package session

import (
	"context"
	"flag"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"meshvpn.local/client/platform/linux/killswitch"
	"meshvpn.local/client/platform/linux/sysexec"
)

var update = flag.Bool("update", false, "rewrite golden files")

func golden(t *testing.T, name, got string) {
	t.Helper()
	p := filepath.Join("testdata", name)
	if *update {
		if err := os.WriteFile(p, []byte(got), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(p) //nolint:gosec // test fixture path
	if err != nil {
		t.Fatalf("%v (run with -update)", err)
	}
	if got != string(want) {
		t.Errorf("%s mismatch (run with -update)\n--- got ---\n%s\n--- want ---\n%s", name, got, want)
	}
}

// transcript renders the calls with their stdin, as a reviewer reads them.
func transcript(f *sysexec.Fake) string {
	var b strings.Builder
	for _, c := range f.Calls {
		b.WriteString("$ " + c.String() + "\n")
		if c.Stdin != "" {
			for _, l := range strings.SplitAfter(strings.TrimRight(c.Stdin, "\n"), "\n") {
				b.WriteString("  | " + strings.TrimRight(l, "\n") + "\n")
			}
		}
	}
	return b.String()
}

func testConfig() Config {
	return Config{
		Endpoints: []killswitch.Endpoint{
			{Addr: netip.MustParseAddr("192.0.2.10"), Port: 443, Proto: killswitch.TCP},
			{Addr: netip.MustParseAddr("192.0.2.10"), Port: 443, Proto: killswitch.UDP},
		},
		LAN:            []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")},
		InboundReplies: true,
	}.WithDefaults()
}

// fakeHost answers like a host with or without systemd-resolved, where the
// kill switch table and the TUN may or may not exist.
func fakeHost(resolved, table, tun bool) *sysexec.Fake {
	return &sysexec.Fake{Respond: func(c sysexec.Call) (string, error) {
		fail := &sysexec.ExitError{Cmd: c.String(), Code: 1}
		switch {
		case c.Name == "resolvectl" && c.Args[0] == "--no-pager" && !resolved:
			return "", fail
		case c.String() == "nft list table inet meshvpn_client" && !table:
			return "", fail
		case c.String() == "ip link show dev mvtun0" && !tun:
			return "", fail
		}
		return "", nil
	}}
}

func TestUpAndCleanStop(t *testing.T) {
	for _, resolved := range []bool{false, true} {
		name := map[bool]string{false: "up_block_only.txt", true: "up_resolved.txt"}[resolved]
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			f := fakeHost(resolved, true, true)
			s := &Session{Runner: f, Config: testConfig()}
			if err := s.Lock(ctx); err != nil {
				t.Fatal(err)
			}
			if err := s.Attach(ctx); err != nil {
				t.Fatal(err)
			}
			if got := s.DNSMode.String(); got != map[bool]string{false: "block-only", true: "resolved"}[resolved] {
				t.Fatalf("dns mode %s", got)
			}
			if err := s.Detach(ctx); err != nil {
				t.Fatal(err)
			}
			if err := s.Unlock(ctx); err != nil {
				t.Fatal(err)
			}
			golden(t, name, transcript(f))
		})
	}
}

// TestUpGeoSplit pins the system state of a geo-split session: the direct
// rule in the routing and the direct exemption in the kill switch.
func TestUpGeoSplit(t *testing.T) {
	ctx := context.Background()
	f := fakeHost(true, true, true)
	c := testConfig()
	c.DirectMark = DefaultDirectMark
	c.DirectDNS = netip.MustParseAddr("198.51.100.53")
	s := &Session{Runner: f, Config: c}
	if err := s.Lock(ctx); err != nil {
		t.Fatal(err)
	}
	if err := s.Attach(ctx); err != nil {
		t.Fatal(err)
	}
	golden(t, "up_geo.txt", transcript(f))
}

func TestDown(t *testing.T) {
	// After kill -9: the TUN is gone, the kill switch and the rules stay.
	f := fakeHost(false, true, false)
	if err := Down(context.Background(), f, Config{}); err != nil {
		t.Fatal(err)
	}
	golden(t, "down_after_kill.txt", transcript(f))

	// Nothing left at all: still succeeds (idempotent).
	f = fakeHost(true, false, false)
	if err := Down(context.Background(), f, Config{}); err != nil {
		t.Fatal(err)
	}
	for _, l := range f.Lines() {
		if strings.HasPrefix(l, "nft delete") || strings.HasPrefix(l, "ip link del") {
			t.Fatalf("deleted an absent piece: %s", l)
		}
	}

	// A stale TUN with resolved: its settings are reverted, the link deleted.
	f = fakeHost(true, true, true)
	if err := Down(context.Background(), f, Config{}); err != nil {
		t.Fatal(err)
	}
	got := strings.Join(f.Lines(), "\n")
	for _, want := range []string{"resolvectl revert mvtun0", "ip link del dev mvtun0", "nft delete table inet meshvpn_client"} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in\n%s", want, got)
		}
	}
}

func TestLockRejectsBadDNSAddr(t *testing.T) {
	for _, a := range []string{"198.18.0.1", "198.18.0.2", "198.18.1.3"} {
		c := testConfig()
		c.DNSAddr = netip.MustParseAddr(a)
		f := &sysexec.Fake{}
		if err := (&Session{Runner: f, Config: c}).Lock(context.Background()); err == nil {
			t.Errorf("%s: want error", a)
		}
		if len(f.Calls) != 0 {
			t.Errorf("%s: ran %v", a, f.Lines())
		}
	}
}

func TestLocalLAN(t *testing.T) {
	p := netip.MustParsePrefix
	got := LocalLAN([]netip.Prefix{
		p("192.168.1.36/24"),
		p("172.17.0.1/16"),
		p("203.0.113.5/24"), // public: never allowed
		p("fe80::1e29:80eb:9098:4f53/64"),
		p("2001:db8::5/64"),
		p("192.168.1.99/24"), // duplicate subnet
		p("10.0.0.1/7"),      // wider than the private range
	})
	want := []netip.Prefix{p("172.17.0.0/16"), p("192.168.1.0/24"), p("fe80::/64")}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v want %v", got, want)
	}
}

// TestMonitorMarkPropagates checks that the opt-in monitor mark reaches
// both the kill switch and the policy routing, and is absent by default.
func TestMonitorMarkPropagates(t *testing.T) {
	c := Config{}.WithDefaults()
	if c.KillSwitch().MonitorMark != 0 || c.Routes().MonitorMark != 0 {
		t.Fatal("monitor mark set by default")
	}
	c.MonitorMark = 0x4d58
	if c.KillSwitch().MonitorMark != 0x4d58 || c.Routes().MonitorMark != 0x4d58 {
		t.Fatalf("monitor mark not propagated: ks=%#x routes=%#x", c.KillSwitch().MonitorMark, c.Routes().MonitorMark)
	}
}

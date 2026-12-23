//go:build linux && !android

package session

import (
	"context"
	"errors"
	"flag"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"meshvpn.local/client/platform/linux/dns"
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
			fail.Stderr = "Error: No such file or directory\nlist table inet meshvpn_client\n"
			return "", fail
		case c.String() == "ip link show dev mvtun0" && !tun:
			fail.Stderr = "Device \"mvtun0\" does not exist.\n"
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

func TestAttachRollsBackOnDNSFailure(t *testing.T) {
	dnsErr := &sysexec.ExitError{Cmd: "resolvectl domain", Code: 1, Stderr: "failed"}
	rmErr := &sysexec.ExitError{Cmd: "ip", Code: 2, Stderr: "RTNETLINK answers: Operation not permitted\n"}

	f := &sysexec.Fake{Respond: func(c sysexec.Call) (string, error) {
		if c.Name == "resolvectl" && len(c.Args) > 0 && c.Args[0] == "domain" {
			return "", dnsErr
		}
		return "", nil
	}}
	s := &Session{Runner: f, Config: testConfig()}
	err := s.Attach(context.Background())
	if !errors.Is(err, dnsErr) {
		t.Fatalf("want dns error %v, got %v", dnsErr, err)
	}
	if s.DNSMode != dns.ModeBlockOnly {
		t.Fatalf("dns mode = %v, want block-only", s.DNSMode)
	}
	want := []string{
		"ip -4 -force -batch -",
		"ip -6 -force -batch -",
		"ip -4 -batch -",
		"resolvectl --no-pager status",
		"resolvectl dns mvtun0 198.18.0.3",
		"resolvectl domain mvtun0 ~.",
		"resolvectl revert mvtun0",
		"ip -4 -force -batch -",
		"ip -6 -force -batch -",
	}
	if got := strings.Join(f.Lines(), "\n"); got != strings.Join(want, "\n") {
		t.Fatalf("calls:\n%s\nwant:\n%s", got, strings.Join(want, "\n"))
	}

	// If route rollback also fails, both errors are surfaced.
	rmCalls := 0
	f = &sysexec.Fake{Respond: func(c sysexec.Call) (string, error) {
		if c.Name == "resolvectl" && len(c.Args) > 0 && c.Args[0] == "domain" {
			return "", dnsErr
		}
		if c.String() == "ip -4 -force -batch -" {
			rmCalls++
			if rmCalls > 1 {
				return "", rmErr
			}
		}
		return "", nil
	}}
	s = &Session{Runner: f, Config: testConfig()}
	err = s.Attach(context.Background())
	if !errors.Is(err, dnsErr) || !errors.Is(err, rmErr) {
		t.Fatalf("want joined dns+routes error, got %v", err)
	}
}

func TestDownSurfacesErrorsAndContinues(t *testing.T) {
	ctx := context.Background()
	permErr := &sysexec.ExitError{Cmd: "ip", Code: 2, Stderr: "RTNETLINK answers: Operation not permitted\n"}
	revErr := &sysexec.ExitError{Cmd: "resolvectl", Code: 1, Stderr: "failed"}
	delErr := &sysexec.ExitError{Cmd: "ip", Code: 2, Stderr: "Device or resource busy\n"}
	nftErr := &sysexec.ExitError{Cmd: "nft", Code: 1, Stderr: "Error: Operation not permitted\n"}

	// Non-absent error inspecting TUN is surfaced, and routes/kill switch still run.
	f := &sysexec.Fake{Respond: func(c sysexec.Call) (string, error) {
		if c.String() == "ip link show dev mvtun0" {
			return "", permErr
		}
		return "", nil
	}}
	err := Down(ctx, f, Config{})
	if !errors.Is(err, permErr) {
		t.Fatalf("want inspect error %v, got %v", permErr, err)
	}
	got := strings.Join(f.Lines(), "\n")
	for _, want := range []string{"ip -4 -force -batch -", "nft delete table inet meshvpn_client"} {
		if !strings.Contains(got, want) {
			t.Errorf("skipped %q after inspect failure:\n%s", want, got)
		}
	}

	// Revert, link delete, routes and unlock errors are all joined and attempted.
	f = &sysexec.Fake{Respond: func(c sysexec.Call) (string, error) {
		switch c.String() {
		case "resolvectl revert mvtun0":
			return "", revErr
		case "ip link del dev mvtun0":
			return "", delErr
		case "nft delete table inet meshvpn_client":
			return "", nftErr
		}
		return "", nil
	}}
	err = Down(ctx, f, Config{})
	for _, want := range []error{revErr, delErr, nftErr} {
		if !errors.Is(err, want) {
			t.Errorf("missing error %v in %v", want, err)
		}
	}

	// Link disappearing between show and del is not an error across iproute2 wordings.
	for name, stderr := range map[string]string{
		"cannot_find":    "Cannot find device \"mvtun0\"\n",
		"does_not_exist": "Device \"mvtun0\" does not exist.\n",
		"no_such_device": "RTNETLINK answers: No such device\n",
		"enoent":         "RTNETLINK answers: No such file or directory\n",
	} {
		t.Run(name, func(t *testing.T) {
			f := &sysexec.Fake{Respond: func(c sysexec.Call) (string, error) {
				if c.String() == "ip link del dev mvtun0" {
					return "", &sysexec.ExitError{Cmd: c.String(), Code: 1, Stderr: stderr}
				}
				return "", nil
			}}
			if err := Down(ctx, f, Config{}); err != nil {
				t.Fatalf("disappeared link treated as error: %v", err)
			}
		})
	}
}

type ctxFakeRunner struct {
	calls   []sysexec.Call
	respond func(ctx context.Context, c sysexec.Call) (string, error)
}

func (r *ctxFakeRunner) Run(ctx context.Context, stdin, name string, args ...string) (string, error) {
	c := sysexec.Call{Name: name, Args: append([]string(nil), args...), Stdin: stdin}
	r.calls = append(r.calls, c)
	if r.respond != nil {
		return r.respond(ctx, c)
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	return "", nil
}

func (r *ctxFakeRunner) lines() []string {
	out := make([]string, len(r.calls))
	for i, c := range r.calls {
		out[i] = c.String()
	}
	return out
}

func TestAttachRollbackSurvivesCancel(t *testing.T) {
	type ctxKey struct{}
	cases := []struct {
		name      string
		cancelCmd string
		wantLines []string
	}{
		{
			name:      "during_dns_probe",
			cancelCmd: "resolvectl --no-pager status",
			wantLines: []string{
				"ip -4 -force -batch -",
				"ip -6 -force -batch -",
				"ip -4 -batch -",
				"resolvectl --no-pager status",
				"ip -4 -force -batch -",
				"ip -6 -force -batch -",
			},
		},
		{
			name:      "during_dns_configure",
			cancelCmd: "resolvectl domain mvtun0 ~.",
			wantLines: []string{
				"ip -4 -force -batch -",
				"ip -6 -force -batch -",
				"ip -4 -batch -",
				"resolvectl --no-pager status",
				"resolvectl dns mvtun0 198.18.0.3",
				"resolvectl domain mvtun0 ~.",
				"resolvectl revert mvtun0",
				"ip -4 -force -batch -",
				"ip -6 -force -batch -",
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.WithValue(context.Background(), ctxKey{}, "keep"))
			defer cancel()

			canceled := false
			rmCalls := 0
			f := &ctxFakeRunner{}
			f.respond = func(callCtx context.Context, c sysexec.Call) (string, error) {
				if c.String() == tc.cancelCmd {
					canceled = true
					cancel()
					return "", callCtx.Err()
				}
				if canceled {
					if callCtx.Err() != nil {
						return "", callCtx.Err()
					}
					d, ok := callCtx.Deadline()
					if !ok || time.Until(d) <= 0 || time.Until(d) > rollbackTimeout {
						t.Errorf("rollback %q ctx missing bounded deadline: ok=%v", c.String(), ok)
					}
					if callCtx.Value(ctxKey{}) != "keep" {
						t.Errorf("rollback %q ctx lost parent value", c.String())
					}
					if strings.Contains(c.String(), "-force -batch -") {
						rmCalls++
					}
					return "", nil
				}
				if err := callCtx.Err(); err != nil {
					return "", err
				}
				return "", nil
			}

			s := &Session{Runner: f, Config: testConfig()}
			err := s.Attach(ctx)
			if !errors.Is(err, context.Canceled) {
				t.Fatalf("want context.Canceled, got %v", err)
			}
			if rmCalls != 2 {
				t.Fatalf("expected 2 live-ctx route rollback calls, got %d", rmCalls)
			}
			if got := strings.Join(f.lines(), "\n"); got != strings.Join(tc.wantLines, "\n") {
				t.Fatalf("calls:\n%s\nwant:\n%s", got, strings.Join(tc.wantLines, "\n"))
			}
		})
	}
}

func TestRecoverReinstallsRoutesAndDNSWithoutTouchingKillSwitch(t *testing.T) {
	ctx := context.Background()
	f := fakeHost(true, true, true)
	s := &Session{Runner: f, Config: testConfig()}
	if err := s.Recover(ctx); err != nil {
		t.Fatalf("Recover: %v", err)
	}
	if s.DNSMode != dns.ModeResolved {
		t.Fatalf("DNSMode = %v, want resolved", s.DNSMode)
	}
	for _, line := range f.Lines() {
		if strings.HasPrefix(line, "nft ") {
			t.Fatalf("Recover must never touch nftables kill switch, got: %s", line)
		}
	}
	want := []string{
		"ip -4 -force -batch -",
		"ip -6 -force -batch -",
		"ip -4 -batch -",
		"resolvectl --no-pager status",
		"resolvectl dns mvtun0 198.18.0.3",
		"resolvectl domain mvtun0 ~.",
		"resolvectl default-route mvtun0 yes",
		"resolvectl llmnr mvtun0 no",
		"resolvectl mdns mvtun0 no",
		"resolvectl dnsovertls mvtun0 no",
	}
	if got := strings.Join(f.Lines(), "\n"); got != strings.Join(want, "\n") {
		t.Fatalf("calls:\n%s\nwant:\n%s", got, strings.Join(want, "\n"))
	}
}

func TestRecoverKeepsRoutesOnDNSFailure(t *testing.T) {
	dnsErr := &sysexec.ExitError{Cmd: "resolvectl domain", Code: 1, Stderr: "failed"}
	f := &sysexec.Fake{Respond: func(c sysexec.Call) (string, error) {
		if c.Name == "resolvectl" && len(c.Args) > 0 && c.Args[0] == "domain" {
			return "", dnsErr
		}
		return "", nil
	}}
	s := &Session{Runner: f, Config: testConfig()}
	err := s.Recover(context.Background())
	if !errors.Is(err, dnsErr) {
		t.Fatalf("want dns error %v, got %v", dnsErr, err)
	}
	// Routes must NOT be rolled back when DNS temporarily fails during recovery:
	// nftables DNAT keeps DNS fail-closed inside the tunnel.
	want := []string{
		"ip -4 -force -batch -",
		"ip -6 -force -batch -",
		"ip -4 -batch -",
		"resolvectl --no-pager status",
		"resolvectl dns mvtun0 198.18.0.3",
		"resolvectl domain mvtun0 ~.",
		"resolvectl revert mvtun0",
	}
	if got := strings.Join(f.Lines(), "\n"); got != strings.Join(want, "\n") {
		t.Fatalf("calls:\n%s\nwant:\n%s", got, strings.Join(want, "\n"))
	}
}

func TestRecoverRouteFailureLeavesKillSwitchArmed(t *testing.T) {
	routeErr := &sysexec.ExitError{Cmd: "ip", Code: 2, Stderr: "RTNETLINK answers: Network is down\n"}
	f := &sysexec.Fake{Respond: func(c sysexec.Call) (string, error) {
		if c.String() == "ip -4 -batch -" {
			return "", routeErr
		}
		return "", nil
	}}
	s := &Session{Runner: f, Config: testConfig()}
	err := s.Recover(context.Background())
	if !errors.Is(err, routeErr) {
		t.Fatalf("want route error %v, got %v", routeErr, err)
	}
	for _, line := range f.Lines() {
		if strings.HasPrefix(line, "nft ") || strings.HasPrefix(line, "resolvectl ") {
			t.Fatalf("unexpected call after route failure: %s", line)
		}
	}
}

func TestRecoverConcurrentWithDetach(_ *testing.T) {
	f := &sysexec.Fake{Respond: func(c sysexec.Call) (string, error) {
		if c.Name == "resolvectl" && len(c.Args) > 0 && c.Args[0] == "--no-pager" {
			return "", &sysexec.ExitError{Cmd: c.String(), Code: 1}
		}
		return "", nil
	}}
	s := &Session{Runner: f, Config: testConfig()}
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for range 10 {
			_ = s.Recover(context.Background())
		}
	}()
	go func() {
		defer wg.Done()
		for range 10 {
			_ = s.Detach(context.Background())
		}
	}()
	wg.Wait()
}

func TestAutoLANUpdatesOnRecover(t *testing.T) {
	p := netip.MustParsePrefix
	ctx := context.Background()

	var addrs []netip.Prefix
	var ifaceErr error
	f := fakeHost(true, true, true)
	cfg := Config{
		Endpoints: []killswitch.Endpoint{
			{Addr: netip.MustParseAddr("192.0.2.10"), Port: 443, Proto: killswitch.TCP},
		},
		AutoLAN:        true,
		InboundReplies: true,
	}.WithDefaults()
	s := &Session{
		Runner: f,
		Config: cfg,
		InterfacePrefixes: func(string) ([]netip.Prefix, error) {
			return addrs, ifaceErr
		},
	}

	// Boot before DHCP: Lock creates empty lan4/lan6 sets (not DefaultLAN).
	if err := s.Lock(ctx); err != nil {
		t.Fatalf("Lock: %v", err)
	}
	lockScript := f.Calls[0].Stdin
	if !strings.Contains(lockScript, "set lan4 {") || !strings.Contains(lockScript, "set lan6 {") {
		t.Fatalf("Lock with AutoLAN missing lan4/lan6 sets:\n%s", lockScript)
	}
	if strings.Contains(lockScript, "192.168.0.0/16") || strings.Contains(lockScript, "10.0.0.0/8") {
		t.Fatalf("Lock with AutoLAN fell back to DefaultLAN:\n%s", lockScript)
	}

	// Recover with no change does not invoke nft.
	f.Calls = nil
	if err := s.Recover(ctx); err != nil {
		t.Fatalf("Recover unchanged: %v", err)
	}
	for _, line := range f.Lines() {
		if strings.HasPrefix(line, "nft ") {
			t.Fatalf("unexpected nft call when LAN unchanged: %s", line)
		}
	}

	// DHCP assigns 192.168.10.5/24 (plus a public address that must be ignored).
	addrs = []netip.Prefix{p("192.168.10.5/24"), p("203.0.113.5/24")}
	f.Calls = nil
	if err := s.Recover(ctx); err != nil {
		t.Fatalf("Recover first LAN: %v", err)
	}
	if len(f.Calls) == 0 || f.Calls[0].String() != "nft -f -" {
		t.Fatalf("expected nft -f - UpdateLAN call, got: %v", f.Lines())
	}
	if got := f.Calls[0].Stdin; !strings.Contains(got, "192.168.10.0/24") || strings.Contains(got, "203.0.113") {
		t.Fatalf("unexpected UpdateLAN script:\n%s", got)
	}

	// Unchanged LAN on next Recover is a no-op for nft.
	f.Calls = nil
	if err := s.Recover(ctx); err != nil {
		t.Fatalf("Recover second unchanged: %v", err)
	}
	for _, line := range f.Lines() {
		if strings.HasPrefix(line, "nft ") {
			t.Fatalf("unexpected nft call when LAN unchanged: %s", line)
		}
	}

	// Wi-Fi switch moves to 192.168.20.5/24: old LAN dropped, new LAN added.
	addrs = []netip.Prefix{p("192.168.20.5/24")}
	f.Calls = nil
	if err := s.Recover(ctx); err != nil {
		t.Fatalf("Recover switched LAN: %v", err)
	}
	if len(f.Calls) == 0 || f.Calls[0].String() != "nft -f -" {
		t.Fatalf("expected nft -f - UpdateLAN call, got: %v", f.Lines())
	}
	if got := f.Calls[0].Stdin; !strings.Contains(got, "192.168.20.0/24") || strings.Contains(got, "192.168.10.0/24") {
		t.Fatalf("unexpected switched UpdateLAN script:\n%s", got)
	}

	// Interface query error must NOT flush lan4/lan6 and must still restore routes.
	ifaceErr = errors.New("netlink unavailable")
	f.Calls = nil
	err := s.Recover(ctx)
	if !errors.Is(err, ifaceErr) {
		t.Fatalf("expected ifaceErr, got %v", err)
	}
	sawRoute := false
	for _, line := range f.Lines() {
		if strings.HasPrefix(line, "nft ") {
			t.Fatalf("must not flush LAN on interface error: %s", line)
		}
		if line == "ip -4 -batch -" {
			sawRoute = true
		}
	}
	if !sawRoute {
		t.Fatalf("routes were not restored despite LAN refresh error: %v", f.Lines())
	}
}

// A bundle update followed by an external flush must restore the new entries,
// not the ones `up` started with.
func TestUpdateEndpointsSurvivesReapply(t *testing.T) {
	ctx := context.Background()
	f := fakeHost(true, true, true)
	s := &Session{Runner: f, Config: testConfig()}
	if err := s.Lock(ctx); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Unlock(ctx) }()
	// reapplied is the script the watcher's re-apply sends to nft.
	reapplied := func() string {
		t.Helper()
		if err := s.reapplyKillSwitch(ctx); err != nil {
			t.Fatal(err)
		}
		return f.Calls[len(f.Calls)-1].Stdin
	}
	ep := func(a string) killswitch.Endpoint {
		return killswitch.Endpoint{Addr: netip.MustParseAddr(a), Port: 443, Proto: killswitch.TCP}
	}
	const oldElem, addedElem = "192.0.2.10 . tcp . 443", "203.0.113.5 . tcp . 443"

	if err := s.UpdateEndpoints(ctx, []killswitch.Endpoint{ep("192.0.2.10"), ep("203.0.113.5")}); err != nil {
		t.Fatal(err)
	}
	if got := reapplied(); !strings.Contains(got, oldElem) || !strings.Contains(got, addedElem) {
		t.Fatalf("addition lost:\n%s", got)
	}
	if err := s.UpdateEndpoints(ctx, []killswitch.Endpoint{ep("203.0.113.5")}); err != nil {
		t.Fatal(err)
	}
	if got := reapplied(); strings.Contains(got, oldElem) || !strings.Contains(got, addedElem) {
		t.Fatalf("removal undone:\n%s", got)
	}
	// An invalid list is not recorded: it would break every later re-apply.
	if err := s.UpdateEndpoints(ctx, []killswitch.Endpoint{{}}); err == nil {
		t.Fatal("invalid endpoint accepted")
	}
	if got := reapplied(); !strings.Contains(got, addedElem) {
		t.Fatalf("invalid update changed the list:\n%s", got)
	}
}

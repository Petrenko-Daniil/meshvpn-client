//go:build linux && !android

package session

import (
	"bufio"
	"context"
	"errors"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"meshvpn.local/client/platform/linux/killswitch"
	"meshvpn.local/client/platform/linux/routes"
	"meshvpn.local/client/platform/linux/sysexec"
)

const (
	envSessionNetns  = "MESHVPN_SESSION_NETNS"
	envSessionHelper = "MESHVPN_SESSION_HELPER"
	sessionReadyTok  = "SESSION-NETNS-READY"
	sessionWAN       = "mvwan0"
	sessionTUN       = "mvtun0"
	sessionMark      = 0x4d56
	sessionDirect    = 0x4d57
)

func netnsSessionConfig() Config {
	return Config{
		TUN:     sessionTUN,
		TUNAddr: netip.MustParsePrefix("198.18.0.1/29"),
		DNSAddr: netip.MustParseAddr("198.18.0.3"),
		Mark:    sessionMark,
		Endpoints: []killswitch.Endpoint{
			{Addr: netip.MustParseAddr("192.0.2.10"), Port: 443, Proto: killswitch.TCP},
		},
		LAN:            []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")},
		InboundReplies: true,
		IPv6:           killswitch.IPv6Block,
		DirectMark:     sessionDirect,
		DirectDNS:      netip.MustParseAddr("198.51.100.53"),
	}.WithDefaults()
}

// TestNetnsSessionSIGKILLRecovery runs Lock + Attach in a helper process inside
// an unprivileged user+net namespace, SIGKILLs the helper, verifies that
// fail-closed state persists, and then verifies that Down leaves zero leftover
// nftables tables, policy-routing rules, routing table entries, or stale TUNs.
func TestNetnsSessionSIGKILLRecovery(t *testing.T) {
	if os.Getenv(envSessionNetns) == "" {
		runSessionInNetns(t, "^TestNetnsSessionSIGKILLRecovery$")
		return
	}
	ctx := context.Background()
	r := sysexec.Exec{}
	t.Log(sessionReadyTok)
	requireFakeResolvectl(t)

	for _, args := range [][]string{
		{"link", "set", "lo", "up"},
		{"link", "add", sessionWAN, "type", "dummy"},
		{"addr", "add", "192.0.2.1/24", "dev", sessionWAN},
		{"link", "set", sessionWAN, "up"},
		{"route", "add", "default", "dev", sessionWAN},
		{"link", "add", sessionTUN, "type", "dummy"},
		{"addr", "add", "198.18.0.1/29", "dev", sessionTUN},
		{"link", "set", sessionTUN, "up"},
	} {
		if _, err := r.Run(ctx, "", "ip", args...); err != nil {
			t.Fatalf("ip %v: %v", args, err)
		}
	}

	pid := startSessionHelperAndSIGKILL(t)
	t.Logf("SIGKILLed helper pid %d", pid)

	// Kill switch table, policy rules, and route table must survive SIGKILL.
	k := killswitch.KillSwitch{Runner: r}
	ok, err := k.Installed(ctx, killswitch.DefaultTable)
	if err != nil || !ok {
		t.Fatalf("kill switch missing after SIGKILL: ok=%v err=%v", ok, err)
	}
	assertRulesPresent(ctx, t, r, routes.DefaultPriority, routes.DefaultPriority-1, routes.DefaultPriority-2)

	// Scenario 1: persistent stale TUN still exists when Down runs.
	if err := Down(ctx, r, Config{TUN: sessionTUN, Mark: sessionMark}); err != nil {
		t.Fatalf("Down (with stale TUN): %v", err)
	}
	assertCleanState(ctx, t, r, k)

	// Scenario 2: TUN vanished with the killed process (no link left).
	if _, err := r.Run(ctx, "", "ip", "link", "add", sessionTUN, "type", "dummy"); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Run(ctx, "", "ip", "link", "set", sessionTUN, "up"); err != nil {
		t.Fatal(err)
	}
	startSessionHelperAndSIGKILL(t)
	if _, err := r.Run(ctx, "", "ip", "link", "del", "dev", sessionTUN); err != nil {
		t.Fatal(err)
	}
	if err := Down(ctx, r, Config{TUN: sessionTUN, Mark: sessionMark}); err != nil {
		t.Fatalf("Down (TUN already vanished): %v", err)
	}
	assertCleanState(ctx, t, r, k)

	// Idempotency: a second Down with nothing left still succeeds cleanly.
	if err := Down(ctx, r, Config{TUN: sessionTUN, Mark: sessionMark}); err != nil {
		t.Fatalf("second Down: %v", err)
	}
	assertCleanState(ctx, t, r, k)
}

const sessionWAN2 = "mvwan1"

// TestNetnsSessionGatewaySwitchAndRecover simulates a Wi-Fi switch (default
// gateway moving from mvwan0 to mvwan1) and wiped policy rules / routing table
// (as NetworkManager or suspend/resume can do) inside an unprivileged user+net
// namespace. It verifies that:
//   - CurrentGateway detects the change (interface and gateway IP),
//   - Recover restores policy rules and table 19798 without touching or
//     recreating the nftables kill switch table (same handle, fail-closed),
//   - unmarked traffic routes via mvtun0 and fwmark-tagged traffic routes via
//     the new gateway mvwan1.
func TestNetnsSessionGatewaySwitchAndRecover(t *testing.T) {
	if os.Getenv(envSessionNetns) == "" {
		runSessionInNetns(t, "^TestNetnsSessionGatewaySwitchAndRecover$")
		return
	}
	ctx := context.Background()
	r := sysexec.Exec{}
	t.Log(sessionReadyTok)
	requireFakeResolvectl(t)

	for _, args := range [][]string{
		{"link", "set", "lo", "up"},
		{"link", "add", sessionWAN, "type", "dummy"},
		{"addr", "add", "192.0.2.2/24", "dev", sessionWAN},
		{"link", "set", sessionWAN, "up"},
		{"route", "add", "default", "via", "192.0.2.1", "dev", sessionWAN, "metric", "100"},
		{"link", "add", sessionWAN2, "type", "dummy"},
		{"addr", "add", "198.51.100.2/24", "dev", sessionWAN2},
		{"link", "set", sessionWAN2, "up"},
		{"link", "add", sessionTUN, "type", "dummy"},
		{"addr", "add", "198.18.0.1/29", "dev", sessionTUN},
		{"link", "set", sessionTUN, "up"},
	} {
		if _, err := r.Run(ctx, "", "ip", args...); err != nil {
			t.Fatalf("ip %v: %v", args, err)
		}
	}

	s := &Session{Runner: r, Config: netnsSessionConfig()}
	if err := s.Lock(ctx); err != nil {
		t.Fatalf("Lock: %v", err)
	}
	if err := s.Attach(ctx); err != nil {
		t.Fatalf("Attach: %v", err)
	}
	t.Cleanup(func() { _ = Down(ctx, r, Config{TUN: sessionTUN, Mark: sessionMark}) })

	// Capture kill switch table handle so we can prove Recover never replaced or deleted it.
	handleBefore, err := r.Run(ctx, "", "nft", "-a", "list", "table", "inet", killswitch.DefaultTable)
	if err != nil {
		t.Fatalf("nft list table: %v", err)
	}
	if !strings.Contains(handleBefore, "policy drop") {
		t.Fatalf("kill switch missing policy drop:\n%s", handleBefore)
	}
	tableHandle := ""
	for _, line := range strings.Split(handleBefore, "\n") {
		if strings.Contains(line, "table inet "+killswitch.DefaultTable) {
			tableHandle = strings.TrimSpace(line)
			break
		}
	}
	if tableHandle == "" {
		t.Fatalf("could not extract table handle from:\n%s", handleBefore)
	}

	gw1, err := s.CurrentGateway()
	if err != nil {
		t.Fatalf("CurrentGateway initial: %v", err)
	}
	if !gw1.Present || gw1.Iface != sessionWAN || gw1.NextHop != netip.MustParseAddr("192.0.2.1") {
		t.Fatalf("unexpected initial gateway: %+v", gw1)
	}

	// Simulate Wi-Fi switch: default route moves to mvwan1 (198.51.100.1).
	if _, err := r.Run(ctx, "", "ip", "route", "del", "default", "dev", sessionWAN); err != nil {
		t.Fatalf("del old default: %v", err)
	}
	if _, err := r.Run(ctx, "", "ip", "route", "add", "default", "via", "198.51.100.1", "dev", sessionWAN2, "metric", "50"); err != nil {
		t.Fatalf("add new default: %v", err)
	}
	gw2, err := s.CurrentGateway()
	if err != nil {
		t.Fatalf("CurrentGateway after switch: %v", err)
	}
	if !gw2.Present || gw2.Iface != sessionWAN2 || gw2.NextHop != netip.MustParseAddr("198.51.100.1") || gw2 == gw1 {
		t.Fatalf("gateway switch not detected: before=%+v after=%+v", gw1, gw2)
	}

	// Simulate wiped policy rules and table (e.g. NetworkManager / sleep-resume reset).
	if err := (routes.Routes{Runner: r}).Remove(ctx, s.Config.Routes()); err != nil {
		t.Fatalf("simulate rule wipe: %v", err)
	}

	// Recover must restore policy rules and table without deleting or recreating nft table.
	if err := s.Recover(ctx); err != nil {
		t.Fatalf("Recover: %v", err)
	}
	handleAfter, err := r.Run(ctx, "", "nft", "-a", "list", "table", "inet", killswitch.DefaultTable)
	if err != nil {
		t.Fatalf("nft list table after Recover: %v", err)
	}
	if !strings.Contains(handleAfter, tableHandle) {
		t.Fatalf("kill switch table changed during Recover:\nbefore: %s\nafter:\n%s", tableHandle, handleAfter)
	}
	assertRulesPresent(ctx, t, r, routes.DefaultPriority, routes.DefaultPriority-1, routes.DefaultPriority-2)

	// Unmarked traffic must route via mvtun0.
	unmarked, err := r.Run(ctx, "", "ip", "route", "get", "203.0.113.99")
	if err != nil {
		t.Fatalf("ip route get unmarked: %v", err)
	}
	if !strings.Contains(unmarked, "dev "+sessionTUN) {
		t.Fatalf("unmarked traffic did not route via %s: %s", sessionTUN, unmarked)
	}

	// Marked outer socket traffic must bypass TUN and use the new gateway mvwan1.
	marked, err := r.Run(ctx, "", "ip", "route", "get", "203.0.113.10", "mark", strconv.FormatUint(sessionMark, 10))
	if err != nil {
		t.Fatalf("ip route get marked: %v", err)
	}
	if !strings.Contains(marked, "dev "+sessionWAN2) || !strings.Contains(marked, "198.51.100.1") {
		t.Fatalf("marked traffic did not route via new gateway %s (198.51.100.1): %s", sessionWAN2, marked)
	}
}

func TestNetnsSessionAutoLAN(t *testing.T) {
	if os.Getenv(envSessionNetns) == "" {
		runSessionInNetns(t, "^TestNetnsSessionAutoLAN$")
		return
	}
	ctx := context.Background()
	r := sysexec.Exec{}
	t.Log(sessionReadyTok)
	requireFakeResolvectl(t)

	for _, args := range [][]string{
		{"link", "set", "lo", "up"},
		{"link", "add", sessionWAN, "type", "dummy"},
		{"link", "set", sessionWAN, "up"},
		{"link", "add", sessionWAN2, "type", "dummy"},
		{"link", "add", sessionTUN, "type", "dummy"},
		{"addr", "add", "198.18.0.1/29", "dev", sessionTUN},
		{"link", "set", sessionTUN, "up"},
	} {
		if _, err := r.Run(ctx, "", "ip", args...); err != nil {
			t.Fatalf("ip %v: %v", args, err)
		}
	}

	cfg := netnsSessionConfig()
	cfg.LAN = nil
	cfg.AutoLAN = true
	s := &Session{Runner: r, Config: cfg}
	if err := s.Lock(ctx); err != nil {
		t.Fatalf("Lock: %v", err)
	}
	if err := s.Attach(ctx); err != nil {
		t.Fatalf("Attach: %v", err)
	}
	t.Cleanup(func() { _ = Down(ctx, r, Config{TUN: sessionTUN, Mark: sessionMark}) })

	// Initially no private address on mvwan0: lan4 is empty.
	out, err := r.Run(ctx, "", "nft", "-a", "list", "table", "inet", killswitch.DefaultTable)
	if err != nil {
		t.Fatalf("nft list table: %v", err)
	}
	if strings.Contains(out, "elements = { 192.168.") {
		t.Fatalf("expected empty lan4 at boot:\n%s", out)
	}
	handle := ""
	for _, line := range strings.Split(out, "\n") {
		if strings.Contains(line, "table inet "+killswitch.DefaultTable) {
			handle = strings.TrimSpace(line)
			break
		}
	}
	if handle == "" {
		t.Fatalf("table handle not found:\n%s", out)
	}

	// Simulate DHCP assigning 192.168.10.2/24 on mvwan0.
	if _, err := r.Run(ctx, "", "ip", "addr", "add", "192.168.10.2/24", "dev", sessionWAN); err != nil {
		t.Fatal(err)
	}
	if err := s.Recover(ctx); err != nil {
		t.Fatalf("Recover after DHCP: %v", err)
	}
	out, err = r.Run(ctx, "", "nft", "-a", "list", "table", "inet", killswitch.DefaultTable)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, handle) || !strings.Contains(out, "192.168.10.0/24") {
		t.Fatalf("expected same table handle and 192.168.10.0/24:\nhandle=%s\n%s", handle, out)
	}

	// Simulate Wi-Fi switch: mvwan0 down, mvwan1 up with 192.168.20.2/24.
	if _, err := r.Run(ctx, "", "ip", "link", "set", sessionWAN, "down"); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Run(ctx, "", "ip", "addr", "add", "192.168.20.2/24", "dev", sessionWAN2); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Run(ctx, "", "ip", "link", "set", sessionWAN2, "up"); err != nil {
		t.Fatal(err)
	}
	if err := s.Recover(ctx); err != nil {
		t.Fatalf("Recover after switch: %v", err)
	}
	out, err = r.Run(ctx, "", "nft", "-a", "list", "table", "inet", killswitch.DefaultTable)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, handle) {
		t.Fatalf("table handle changed during Recover:\nbefore: %s\nafter:\n%s", handle, out)
	}
	if !strings.Contains(out, "192.168.20.0/24") || strings.Contains(out, "192.168.10.0/24") {
		t.Fatalf("expected 192.168.20.0/24 only after switch:\n%s", out)
	}
}

func TestNetnsSessionHelper(t *testing.T) {
	if os.Getenv(envSessionHelper) == "" {
		t.Skip("helper process only")
	}
	ctx := context.Background()
	s := &Session{Runner: sysexec.Exec{}, Config: netnsSessionConfig()}
	if err := s.Lock(ctx); err != nil {
		t.Fatal(err)
	}
	if err := s.Attach(ctx); err != nil {
		t.Fatal(err)
	}
	_, _ = os.Stdout.WriteString("APPLIED\n")
	time.Sleep(60 * time.Second)
	t.Fatal("helper was not killed")
}

func startSessionHelperAndSIGKILL(t *testing.T) int {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestNetnsSessionHelper$", "-test.count=1") //nolint:gosec // re-exec of test binary
	cmd.Env = append(os.Environ(), envSessionHelper+"=1")
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	sc := bufio.NewScanner(out)
	applied := false
	for sc.Scan() {
		if strings.Contains(sc.Text(), "APPLIED") {
			applied = true
			break
		}
	}
	if !applied {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		t.Fatal("helper did not apply session")
	}
	if err := cmd.Process.Signal(syscall.SIGKILL); err != nil {
		t.Fatal(err)
	}
	err = cmd.Wait()
	var ee *exec.ExitError
	if !errors.As(err, &ee) || ee.Sys().(syscall.WaitStatus).Signal() != syscall.SIGKILL {
		t.Fatalf("helper did not die from SIGKILL: %v", err)
	}
	return cmd.Process.Pid
}

func assertRulesPresent(ctx context.Context, t *testing.T, r sysexec.Runner, prios ...int) {
	t.Helper()
	out, err := r.Run(ctx, "", "ip", "-4", "rule", "show")
	if err != nil {
		t.Fatalf("ip -4 rule show: %v", err)
	}
	for _, p := range prios {
		prefix := strconv.Itoa(p) + ":"
		found := false
		for _, line := range strings.Split(out, "\n") {
			if strings.HasPrefix(strings.TrimSpace(line), prefix) {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("expected priority %d in rules:\n%s", p, out)
		}
	}
	rt, err := r.Run(ctx, "", "ip", "-4", "route", "show", "table", strconv.Itoa(routes.DefaultTable))
	if err != nil || !strings.Contains(rt, sessionTUN) {
		t.Fatalf("expected route to %s in table %d, got %q err=%v", sessionTUN, routes.DefaultTable, rt, err)
	}
}

func assertCleanState(ctx context.Context, t *testing.T, r sysexec.Runner, k killswitch.KillSwitch) {
	t.Helper()
	ok, err := k.Installed(ctx, killswitch.DefaultTable)
	if err != nil || ok {
		t.Fatalf("kill switch table still present after Down: ok=%v err=%v", ok, err)
	}
	if _, err := r.Run(ctx, "", "ip", "link", "show", "dev", sessionTUN); err == nil {
		t.Fatalf("stale TUN %s still exists after Down", sessionTUN)
	}
	for _, fam := range []string{"-4", "-6"} {
		out, err := r.Run(ctx, "", "ip", fam, "rule", "show")
		if err != nil {
			t.Fatalf("ip %s rule show: %v", fam, err)
		}
		for _, p := range []int{routes.DefaultPriority, routes.DefaultPriority - 1, routes.DefaultPriority - 2, routes.DefaultPriority - 3} {
			prefix := strconv.Itoa(p) + ":"
			for _, line := range strings.Split(out, "\n") {
				if strings.HasPrefix(strings.TrimSpace(line), prefix) {
					t.Fatalf("leftover %s rule at priority %d after Down:\n%s", fam, p, out)
				}
			}
		}
		rt, err := r.Run(ctx, "", "ip", fam, "route", "show", "table", strconv.Itoa(routes.DefaultTable))
		if err == nil && strings.TrimSpace(rt) != "" {
			t.Fatalf("leftover %s routes in table %d after Down:\n%s", fam, routes.DefaultTable, rt)
		}
	}
}

const envRequireNetns = "MESHVPN_REQUIRE_NETNS"

func skipOrFatalNetns(t *testing.T, format string, args ...any) {
	t.Helper()
	if os.Getenv(envRequireNetns) == "1" {
		t.Fatalf(format, args...)
	}
	t.Skipf(format, args...)
}

// envFakeBinDir names the directory holding the fake resolvectl. The
// namespace only isolates the network: D-Bus sockets stay reachable, so the
// real resolvectl would talk to the host's systemd-resolved. The fake shadows
// it on PATH; requireFakeResolvectl makes the inner run fail if it does not.
const envFakeBinDir = "MESHVPN_SESSION_FAKE_BIN"

// fakeResolvectlScript accepts every resolvectl call and succeeds, so the
// session takes the systemd-resolved code path without any host access.
const fakeResolvectlScript = "#!/bin/sh\nexit 0\n"

func writeFakeResolvectl(t *testing.T, dir string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, "resolvectl"), []byte(fakeResolvectlScript), 0o700); err != nil { //nolint:gosec // test-only executable in a temp dir
		t.Fatal(err)
	}
}

// requireFakeResolvectl fails the inner namespace run unless resolvectl
// resolves to the fake, so the real host resolver is never reached.
func requireFakeResolvectl(t *testing.T) {
	t.Helper()
	dir := os.Getenv(envFakeBinDir)
	if dir == "" {
		t.Fatalf("%s not set inside namespace", envFakeBinDir)
	}
	got, err := exec.LookPath("resolvectl")
	if err != nil || filepath.Dir(got) != dir {
		t.Fatalf("resolvectl resolves to %q (err=%v), want fake in %s", got, err, dir)
	}
}

// namespaceEnv returns the parent environment with PATH prefixed by dir.
func namespaceEnv(dir string) []string {
	env := []string{envSessionNetns + "=1", envFakeBinDir + "=" + dir}
	path := "PATH=" + dir + string(os.PathListSeparator) + os.Getenv("PATH")
	for _, kv := range os.Environ() {
		if strings.HasPrefix(kv, "PATH=") || strings.HasPrefix(kv, envSessionNetns+"=") || strings.HasPrefix(kv, envFakeBinDir+"=") {
			continue
		}
		env = append(env, kv)
	}
	return append(env, path)
}

func runSessionInNetns(t *testing.T, pattern string) {
	t.Helper()
	unshare, err := exec.LookPath("unshare")
	if err != nil {
		skipOrFatalNetns(t, "unshare not available")
	}
	if _, err := exec.LookPath("nft"); err != nil {
		skipOrFatalNetns(t, "nft not available")
	}
	if _, err := exec.LookPath("ip"); err != nil {
		skipOrFatalNetns(t, "ip not available")
	}
	fakeBin := t.TempDir()
	writeFakeResolvectl(t, fakeBin)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, unshare, "-rn", os.Args[0], "-test.run="+pattern, "-test.v", "-test.count=1") //nolint:gosec // re-exec of test binary
	cmd.Env = namespaceEnv(fakeBin)
	out, err := cmd.CombinedOutput()
	if !strings.Contains(string(out), sessionReadyTok) {
		skipOrFatalNetns(t, "rootless user+net namespace unavailable: %v: %s", err, out)
	}
	t.Logf("namespace run:\n%s", out)
	if err != nil {
		t.Fatalf("namespace run failed: %v", err)
	}
}

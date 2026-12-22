//go:build linux && !android

package killswitch

import (
	"bufio"
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"meshvpn.local/client/platform/linux/sysexec"
)

// The integration test runs the real nft inside a rootless user+net
// namespace (`unshare -rn`), so it needs no root and cannot touch the host's
// network. It is skipped where unprivileged user namespaces or nft are not
// available.

const (
	envNetns   = "MESHVPN_KS_NETNS"
	envHelper  = "MESHVPN_KS_HELPER"
	testTable  = "meshvpn_ks_test"
	testMark   = 0x4d56
	wanIface   = "mvwan0"
	tunIface   = "mvtun0"
	readyToken = "NETNS-READY"
)

func nsConfig(eps ...Endpoint) Config {
	return Config{Table: testTable, TUN: tunIface, Mark: testMark, Endpoints: eps}
}

func TestNetnsKillSwitch(t *testing.T) {
	if os.Getenv(envNetns) == "" {
		runInNetns(t, "^TestNetnsKillSwitch$")
		return
	}
	ctx := context.Background()
	r := sysexec.Exec{}
	t.Log(readyToken)
	setupLinks(ctx, t, r)
	k := KillSwitch{Runner: r}

	// Baseline: without the kill switch everything leaves.
	mustSend(t, "udp4", "192.0.2.50:9999", 0)

	endpoint := ep("192.0.2.10:443", UDP)
	if err := k.Apply(ctx, nsConfig(endpoint)); err != nil {
		t.Fatal(err)
	}

	// (a) Not allowed: dropped (a local sender sees EPERM).
	mustDrop(t, "udp4", "192.0.2.50:9999", 0)
	mustDrop(t, "udp4", "192.0.2.50:9999", testMark) // mark alone is not enough
	mustDrop(t, "udp4", "192.0.2.10:443", 0)         // endpoint without mark
	mustDrop(t, "tcp4", "192.0.2.10:443", testMark)  // wrong protocol
	mustDrop(t, "udp4", "192.0.2.53:53", 0)          // DNS outside the tunnel
	mustDrop(t, "udp6", "[2001:db8::50]:9999", 0)    // IPv6 under the block policy

	// (b) Allowed: marked packets to the endpoint, anything into the TUN.
	before := txPackets(t, wanIface)
	mustSend(t, "udp4", "192.0.2.10:443", testMark)
	if after := txPackets(t, wanIface); after <= before {
		t.Fatalf("allowed packet did not leave %s: tx %d -> %d", wanIface, before, after)
	}
	mustSend(t, "udp4", "198.51.100.20:9999", 0)
	mustSend(t, "udp4", "198.51.100.53:53", 0) // DNS through the tunnel

	c, err := k.Counters(ctx, testTable)
	if err != nil {
		t.Fatal(err)
	}
	if c[CounterDNSBlocked] == 0 || c[CounterIPv6Blocked] == 0 || c[CounterLeaked] == 0 {
		t.Fatalf("counters not incremented: %v", c)
	}
	t.Logf("(a)/(b) ok; counters %v", c)

	// Path switch: the endpoint set is swapped atomically.
	next := ep("192.0.2.11:8443", TCP)
	if err := k.Update(ctx, testTable, []Endpoint{next}); err != nil {
		t.Fatal(err)
	}
	mustDrop(t, "udp4", "192.0.2.10:443", testMark)

	// (c) The process that applied the table is killed with SIGKILL: the
	// table stays and keeps dropping.
	if err := k.Remove(ctx, testTable); err != nil {
		t.Fatal(err)
	}
	mustSend(t, "udp4", "192.0.2.50:9999", 0)
	pid := applyInHelperAndKill(t)
	ok, err := k.Installed(ctx, testTable)
	if err != nil || !ok {
		t.Fatalf("table gone after SIGKILL of pid %d: ok=%v err=%v", pid, ok, err)
	}
	mustDrop(t, "udp4", "192.0.2.50:9999", 0)
	mustDrop(t, "udp6", "[2001:db8::50]:9999", 0)
	mustSend(t, "udp4", "192.0.2.10:443", testMark)
	t.Logf("(c) ok: table %s still installed and dropping after SIGKILL of pid %d", testTable, pid)

	// Restart re-adopts: Apply over the leftover table is atomic and works.
	if err := k.Apply(ctx, nsConfig(next)); err != nil {
		t.Fatal(err)
	}
	mustDrop(t, "udp4", "192.0.2.10:443", testMark)

	// Explicit down opens the network.
	if err := k.Remove(ctx, testTable); err != nil {
		t.Fatal(err)
	}
	mustSend(t, "udp4", "192.0.2.50:9999", 0)
}

// TestNetnsDNSRedirect checks the `meshvpn up` table: DNS to any address
// goes into the TUN, marked sockets are not redirected, and the table with
// inbound replies and a LAN allow-list is accepted by the kernel.
func TestNetnsDNSRedirect(t *testing.T) {
	if os.Getenv(envNetns) == "" {
		runInNetns(t, "^TestNetnsDNSRedirect$")
		return
	}
	ctx := context.Background()
	r := sysexec.Exec{}
	t.Log(readyToken)
	setupLinks(ctx, t, r)
	k := KillSwitch{Runner: r}
	cfg := nsConfig(ep("192.0.2.10:443", TCP))
	cfg.DNSRedirect = netip.MustParseAddr("198.51.100.53")
	cfg.AllowInboundReplies = true
	cfg.AllowLAN = true
	cfg.LAN = []netip.Prefix{netip.MustParsePrefix("192.0.2.0/25")}
	if err := k.Apply(ctx, cfg); err != nil {
		t.Fatal(err)
	}
	wan, tun := txPackets(t, wanIface), txPackets(t, tunIface)
	mustSend(t, "udp4", "192.0.2.53:53", 0) // LAN resolver: redirected into the TUN
	mustSend(t, "udp4", "192.0.2.200:53", 0)
	if got := txPackets(t, tunIface); got < tun+2 {
		t.Fatalf("DNS not redirected into %s: tx %d -> %d", tunIface, tun, got)
	}
	if got := txPackets(t, wanIface); got != wan {
		t.Fatalf("DNS left by %s: tx %d -> %d", wanIface, wan, got)
	}
	mustDrop(t, "udp4", "192.0.2.53:53", testMark) // marked: not redirected, blocked
	mustSend(t, "udp4", "192.0.2.20:9999", 0)      // LAN allow-list
	mustDrop(t, "udp4", "192.0.2.200:9999", 0)     // outside the LAN prefix

	// The TUN vanishes with a killed process: the redirect stays, and the
	// redirected query, now routed to the physical link, is dropped.
	for _, c := range [][]string{{"route", "add", "default", "dev", wanIface}, {"link", "del", tunIface}} {
		if _, err := r.Run(ctx, "", "ip", c...); err != nil {
			t.Fatal(err)
		}
	}
	wan = txPackets(t, wanIface)
	mustDrop(t, "udp4", "192.0.2.53:53", 0)
	if got := txPackets(t, wanIface); got != wan {
		t.Fatalf("redirected DNS left by %s without the TUN: tx %d -> %d", wanIface, wan, got)
	}
	if err := k.Remove(ctx, testTable); err != nil {
		t.Fatal(err)
	}
}

// TestNetnsHelperApply is the process that gets SIGKILLed in (c).
// TestNetnsGeoDirect checks the geo-split exemption: only sockets with the
// direct mark leave outside the TUN, to any IPv4 address but never as DNS
// (except port 53 of the domestic resolver), never as IPv6, and their DNS
// is not redirected into the TUN.
func TestNetnsGeoDirect(t *testing.T) {
	if os.Getenv(envNetns) == "" {
		runInNetns(t, "^TestNetnsGeoDirect$")
		return
	}
	const directMark = 0x4d57
	ctx := context.Background()
	r := sysexec.Exec{}
	t.Log(readyToken)
	setupLinks(ctx, t, r)
	k := KillSwitch{Runner: r}
	cfg := nsConfig(ep("192.0.2.10:443", TCP))
	cfg.DNSRedirect = netip.MustParseAddr("198.51.100.53")
	cfg.DirectMark = directMark
	cfg.DirectDNS = netip.MustParseAddr("192.0.2.53")
	if err := k.Apply(ctx, cfg); err != nil {
		t.Fatal(err)
	}
	wan := txPackets(t, wanIface)
	mustSend(t, "udp4", "192.0.2.50:9999", directMark)
	mustSend(t, "udp4", "192.0.2.53:53", directMark) // domestic resolver, not redirected
	if got := txPackets(t, wanIface); got < wan+2 {
		t.Fatalf("direct packets did not leave %s: tx %d -> %d", wanIface, wan, got)
	}
	mustDrop(t, "udp4", "192.0.2.50:9999", 0)            // unmarked: kill switch
	mustDrop(t, "udp4", "192.0.2.50:9999", directMark+1) // any other mark
	mustDrop(t, "udp4", "192.0.2.60:53", directMark)     // another resolver
	mustDrop(t, "udp4", "192.0.2.53:853", directMark)    // DoT never direct
	mustDrop(t, "udp6", "[2001:db8::50]:9999", directMark)

	tun := txPackets(t, tunIface)
	wan = txPackets(t, wanIface)
	mustSend(t, "udp4", "192.0.2.53:53", 0) // unmarked DNS: into the TUN
	if txPackets(t, tunIface) <= tun || txPackets(t, wanIface) != wan {
		t.Fatal("unmarked DNS to the domestic resolver was not redirected into the TUN")
	}
	c, err := k.Counters(ctx, testTable)
	if err != nil {
		t.Fatal(err)
	}
	if c[CounterGeoDirect] < 2 {
		t.Fatalf("geo_direct counter %v", c)
	}
	if err := k.Remove(ctx, testTable); err != nil {
		t.Fatal(err)
	}
}

// TestNetnsMonitorMark checks the opt-in monitor exemption: sockets with
// the monitor mark leave by the physical link to any address, DNS and IPv6
// included, and their DNS is not redirected into the TUN; without the mark
// the same packets stay blocked.
func TestNetnsMonitorMark(t *testing.T) {
	if os.Getenv(envNetns) == "" {
		runInNetns(t, "^TestNetnsMonitorMark$")
		return
	}
	const monitorMark = 0x4d58
	ctx := context.Background()
	r := sysexec.Exec{}
	t.Log(readyToken)
	setupLinks(ctx, t, r)
	k := KillSwitch{Runner: r}
	cfg := nsConfig(ep("192.0.2.10:443", TCP))
	cfg.DNSRedirect = netip.MustParseAddr("198.51.100.53")
	cfg.DirectMark = 0x4d57
	cfg.MonitorMark = monitorMark
	if err := k.Apply(ctx, cfg); err != nil {
		t.Fatal(err)
	}
	wan, tun := txPackets(t, wanIface), txPackets(t, tunIface)
	mustSend(t, "udp4", "192.0.2.50:9999", monitorMark)
	mustSend(t, "udp4", "192.0.2.53:53", monitorMark) // DNS, not redirected
	mustSend(t, "udp4", "192.0.2.53:853", monitorMark)
	mustSend(t, "udp6", "[2001:db8::50]:9999", monitorMark) // under the IPv6 block
	if got := txPackets(t, wanIface); got < wan+4 {
		t.Fatalf("monitor packets did not leave %s: tx %d -> %d", wanIface, wan, got)
	}
	if got := txPackets(t, tunIface); got != tun {
		t.Fatalf("monitor packets went into %s: tx %d -> %d", tunIface, tun, got)
	}
	mustDrop(t, "udp4", "192.0.2.50:9999", 0)
	mustDrop(t, "udp4", "192.0.2.50:9999", monitorMark+1)
	mustDrop(t, "udp6", "[2001:db8::50]:9999", 0)
	c, err := k.Counters(ctx, testTable)
	if err != nil {
		t.Fatal(err)
	}
	if c[CounterMonitor] < 4 {
		t.Fatalf("monitor counter %v", c)
	}
	if err := k.Remove(ctx, testTable); err != nil {
		t.Fatal(err)
	}
}

func TestNetnsHelperApply(t *testing.T) {
	if os.Getenv(envHelper) == "" {
		t.Skip("helper process only")
	}
	k := KillSwitch{Runner: sysexec.Exec{}}
	if err := k.Apply(context.Background(), nsConfig(ep("192.0.2.10:443", UDP))); err != nil {
		t.Fatal(err)
	}
	_, _ = os.Stdout.WriteString("APPLIED\n")
	time.Sleep(60 * time.Second) // killed long before
	t.Fatal("helper was not killed")
}

func applyInHelperAndKill(t *testing.T) int {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestNetnsHelperApply$", "-test.count=1") //nolint:gosec // re-exec of the test binary
	cmd.Env = append(os.Environ(), envHelper+"=1")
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
		t.Fatal("helper did not apply the kill switch")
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

const envRequireNetns = "MESHVPN_REQUIRE_NETNS"

func skipOrFatalNetns(t *testing.T, format string, args ...any) {
	t.Helper()
	if os.Getenv(envRequireNetns) == "1" {
		t.Fatalf(format, args...)
	}
	t.Skipf(format, args...)
}

func runInNetns(t *testing.T, pattern string) {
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
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, unshare, "-rn", os.Args[0], "-test.run="+pattern, "-test.v", "-test.count=1") //nolint:gosec // re-exec of the test binary
	cmd.Env = append(os.Environ(), envNetns+"=1")
	out, err := cmd.CombinedOutput()
	if !strings.Contains(string(out), readyToken) {
		skipOrFatalNetns(t, "rootless user+net namespace unavailable: %v: %s", err, out)
	}
	t.Logf("namespace run:\n%s", out)
	if err != nil {
		t.Fatalf("namespace run failed: %v", err)
	}
}

func setupLinks(ctx context.Context, t *testing.T, r sysexec.Runner) {
	t.Helper()
	cmds := [][]string{
		{"link", "set", "lo", "up"},
		{"link", "add", wanIface, "type", "dummy"},
		{"addr", "add", "192.0.2.1/24", "dev", wanIface},
		{"-6", "addr", "add", "2001:db8::1/64", "dev", wanIface, "nodad"},
		{"link", "set", wanIface, "up"},
		// A dummy link stands in for the TUN: rules match it by name.
		{"link", "add", tunIface, "type", "dummy"},
		{"addr", "add", "198.51.100.1/24", "dev", tunIface},
		{"link", "set", tunIface, "up"},
	}
	for _, c := range cmds {
		if _, err := r.Run(ctx, "", "ip", c...); err != nil {
			t.Fatal(err)
		}
	}
}

func send(network, addr string, mark int) error {
	d := net.Dialer{Timeout: 2 * time.Second}
	if mark != 0 {
		d.Control = func(_, _ string, c syscall.RawConn) error {
			var serr error
			err := c.Control(func(fd uintptr) {
				serr = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_MARK, mark)
			})
			if err != nil {
				return err
			}
			return serr
		}
	}
	conn, err := d.Dial(network, addr)
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()
	_, err = conn.Write([]byte("leak-probe"))
	return err
}

func mustSend(t *testing.T, network, addr string, mark int) {
	t.Helper()
	if err := send(network, addr, mark); err != nil {
		t.Fatalf("%s %s mark=%#x: want pass, got %v", network, addr, mark, err)
	}
}

func mustDrop(t *testing.T, network, addr string, mark int) {
	t.Helper()
	err := send(network, addr, mark)
	if err == nil {
		t.Fatalf("%s %s mark=%#x: want drop, packet left", network, addr, mark)
	}
	if !errors.Is(err, syscall.EPERM) && !isTimeout(err) {
		t.Fatalf("%s %s mark=%#x: unexpected error %v", network, addr, mark, err)
	}
}

func isTimeout(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

func txPackets(t *testing.T, iface string) uint64 {
	t.Helper()
	// /proc/net/dev follows the reader's network namespace; /sys does not
	// (it shows the namespace that mounted it).
	b, err := os.ReadFile("/proc/net/dev")
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(string(b), "\n") {
		name, rest, ok := strings.Cut(line, ":")
		if !ok || strings.TrimSpace(name) != iface {
			continue
		}
		f := strings.Fields(rest)
		if len(f) < 10 {
			t.Fatalf("short /proc/net/dev line: %q", line)
		}
		n, err := strconv.ParseUint(f[9], 10, 64)
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	t.Fatalf("%s not in /proc/net/dev", iface)
	return 0
}

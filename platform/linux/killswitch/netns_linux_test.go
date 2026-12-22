//go:build linux && !android

package killswitch

import (
	"bufio"
	"context"
	"errors"
	"io"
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

	// The integrity check must recognise real `nft list` output, and notice
	// a flushed chain as well as a removed table.
	if ok, err := k.Healthy(ctx, testTable); err != nil || !ok {
		t.Fatalf("healthy after Apply: ok=%v err=%v", ok, err)
	}
	if _, err := r.Run(ctx, "", "nft", "flush", "chain", "inet", testTable, "output"); err != nil {
		t.Fatal(err)
	}
	if ok, err := k.Healthy(ctx, testTable); err != nil || ok {
		t.Fatalf("healthy after flush: ok=%v err=%v", ok, err)
	}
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

func TestNetnsInboundRepliesFailClosed(t *testing.T) {
	if os.Getenv(envNetns) == "" {
		runInNetns(t, "^TestNetnsInboundRepliesFailClosed$")
		return
	}
	ctx := context.Background()
	r := sysexec.Exec{}
	t.Log(readyToken)

	const (
		hostVeth = "mvhost0"
		peerVeth = "mvpeer0"
	)
	for _, c := range [][]string{
		{"link", "set", "lo", "up"},
		{"link", "add", tunIface, "type", "dummy"},
		{"addr", "add", "198.51.100.1/24", "dev", tunIface},
		{"link", "set", tunIface, "up"},
		{"link", "add", hostVeth, "type", "veth", "peer", "name", peerVeth},
		{"addr", "add", "192.0.2.1/24", "dev", hostVeth},
		{"addr", "add", "203.0.113.1/24", "dev", hostVeth},
		{"-6", "addr", "add", "2001:db8::1/64", "dev", hostVeth, "nodad"},
		{"link", "set", hostVeth, "up"},
	} {
		if _, err := r.Run(ctx, "", "ip", c...); err != nil {
			t.Fatalf("ip %v: %v", c, err)
		}
	}

	// Start peer process in a child network namespace with mvpeer0.
	peerIn, peerOut, peerDone := startPeerNetns(t, peerVeth)
	defer peerDone()

	// Echo listener on host (TCP IPv4+IPv6 on :2222 and :2223).
	closeEcho := startEchoServer(t, "tcp", ":2222")
	defer closeEcho()
	closeEcho2 := startEchoServer(t, "tcp", ":2223")
	defer closeEcho2()

	// Establish a LAN TCP connection BEFORE the kill switch is applied.
	if resp := peerCmd(t, peerIn, peerOut, "OPEN lan1 192.0.2.1:2222"); resp != "OK" {
		t.Fatalf("open lan1 before apply: %s", resp)
	}
	if resp := peerCmd(t, peerIn, peerOut, "ECHO lan1 before"); resp != "OK before" {
		t.Fatalf("echo lan1 before apply: %s", resp)
	}

	// Apply kill switch: AllowInboundReplies=true, AllowLAN=true (192.0.2.0/24 only), IPv6Block.
	k := KillSwitch{Runner: r}
	cfg := Config{
		Table:               testTable,
		TUN:                 tunIface,
		Mark:                testMark,
		AllowLAN:            true,
		LAN:                 []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")},
		AllowInboundReplies: true,
		IPv6:                IPv6Block,
	}
	if err := k.Apply(ctx, cfg); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = k.Remove(ctx, testTable) }()

	// Existing LAN TCP connection must NOT be cut.
	if resp := peerCmd(t, peerIn, peerOut, "ECHO lan1 after"); resp != "OK after" {
		t.Fatalf("existing LAN connection broken: %s", resp)
	}
	// New inbound LAN TCP connection must succeed.
	if resp := peerCmd(t, peerIn, peerOut, "DIAL 192.0.2.1:2222 new-lan"); resp != "OK new-lan" {
		t.Fatalf("new LAN inbound failed: %s", resp)
	}
	// New inbound non-LAN IPv4 connection MUST be blocked by default.
	if resp := peerCmd(t, peerIn, peerOut, "DIAL 203.0.113.1:2222 non-lan"); !strings.HasPrefix(resp, "ERR") {
		t.Fatalf("non-LAN IPv4 inbound leaked reply: %s", resp)
	}
	// New inbound IPv6 connection under IPv6Block MUST be blocked.
	if resp := peerCmd(t, peerIn, peerOut, "DIAL [2001:db8::1]:2222 v6"); !strings.HasPrefix(resp, "ERR") {
		t.Fatalf("IPv6 inbound under IPv6Block leaked reply: %s", resp)
	}
	// Pre-existing outbound connection to non-LAN must NOT leak replies when
	// the remote side sends a mid-stream packet after the kill switch is on.
	if resp := peerCmd(t, peerIn, peerOut, "OPEN nonlan_mid 203.0.113.1:2222"); !strings.HasPrefix(resp, "ERR") {
		t.Fatalf("unexpected open nonlan_mid: %s", resp)
	}
	_ = peerCmd(t, peerIn, peerOut, "CLOSE lan1")

	// Explicit InboundPorts lets pure TCP SYN from non-LAN reach :2222 only,
	// while still blocking :2223, IPv6 under IPv6Block, and mid-stream packets
	// on an already-opened connection to :2223.
	if err := k.Remove(ctx, testTable); err != nil {
		t.Fatal(err)
	}
	if resp := peerCmd(t, peerIn, peerOut, "OPEN pre2223 203.0.113.1:2223"); resp != "OK" {
		t.Fatalf("open pre2223 before apply: %s", resp)
	}
	if resp := peerCmd(t, peerIn, peerOut, "ECHO pre2223 before"); resp != "OK before" {
		t.Fatalf("echo pre2223 before apply: %s", resp)
	}
	cfg.InboundPorts = []uint16{2222}
	if err := k.Apply(ctx, cfg); err != nil {
		t.Fatal(err)
	}
	if resp := peerCmd(t, peerIn, peerOut, "DIAL 203.0.113.1:2222 port-ok"); resp != "OK port-ok" {
		t.Fatalf("allowed InboundPort 2222 failed: %s", resp)
	}
	if resp := peerCmd(t, peerIn, peerOut, "DIAL 203.0.113.1:2223 port-deny"); !strings.HasPrefix(resp, "ERR") {
		t.Fatalf("disallowed port 2223 leaked reply: %s", resp)
	}
	if resp := peerCmd(t, peerIn, peerOut, "ECHO pre2223 mid"); !strings.HasPrefix(resp, "ERR") {
		t.Fatalf("mid-stream non-LAN connection on :2223 leaked reply: %s", resp)
	}
	if resp := peerCmd(t, peerIn, peerOut, "DIAL [2001:db8::1]:2222 v6-port"); !strings.HasPrefix(resp, "ERR") {
		t.Fatalf("IPv6 to InboundPort under IPv6Block leaked reply: %s", resp)
	}
	_ = peerCmd(t, peerIn, peerOut, "CLOSE pre2223")
}

// TestNetnsUpdateLAN verifies that DynamicLAN starts empty (boot before DHCP),
// UpdateLAN atomically swaps lan4/lan6 without replacing the table, closes the
// old LAN immediately, and keeps DNS blocked for the new LAN.
func TestNetnsUpdateLAN(t *testing.T) {
	if os.Getenv(envNetns) == "" {
		runInNetns(t, "^TestNetnsUpdateLAN$")
		return
	}
	ctx := context.Background()
	r := sysexec.Exec{}
	t.Log(readyToken)
	setupLinks(ctx, t, r)
	for _, c := range [][]string{
		{"addr", "add", "192.168.10.1/24", "dev", wanIface},
		{"addr", "add", "192.168.20.1/24", "dev", wanIface},
	} {
		if _, err := r.Run(ctx, "", "ip", c...); err != nil {
			t.Fatal(err)
		}
	}
	k := KillSwitch{Runner: r}
	cfg := nsConfig(ep("192.0.2.10:443", TCP))
	cfg.AllowLAN = true
	cfg.DynamicLAN = true
	if err := k.Apply(ctx, cfg); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = k.Remove(ctx, testTable) }()

	// Boot before DHCP: empty LAN sets block everything.
	mustDrop(t, "udp4", "192.168.10.20:9999", 0)
	mustDrop(t, "udp4", "192.168.20.20:9999", 0)

	handleBefore := tableHandle(ctx, t, r, testTable)

	// Acquire first LAN (including an overlapping prefix).
	if err := k.UpdateLAN(ctx, testTable, []netip.Prefix{
		netip.MustParsePrefix("192.168.10.0/24"),
		netip.MustParsePrefix("192.168.10.128/25"),
	}); err != nil {
		t.Fatal(err)
	}
	if got := tableHandle(ctx, t, r, testTable); got != handleBefore {
		t.Fatalf("table replaced during UpdateLAN: before=%q after=%q", handleBefore, got)
	}
	mustSend(t, "udp4", "192.168.10.20:9999", 0)
	mustDrop(t, "udp4", "192.168.10.53:53", 0) // DNS stays blocked
	mustDrop(t, "udp4", "192.168.20.20:9999", 0)

	// Switch to second LAN: new LAN works, old LAN is closed immediately.
	if err := k.UpdateLAN(ctx, testTable, []netip.Prefix{netip.MustParsePrefix("192.168.20.0/24")}); err != nil {
		t.Fatal(err)
	}
	if got := tableHandle(ctx, t, r, testTable); got != handleBefore {
		t.Fatalf("table replaced during second UpdateLAN: before=%q after=%q", handleBefore, got)
	}
	mustSend(t, "udp4", "192.168.20.20:9999", 0)
	mustDrop(t, "udp4", "192.168.20.53:53", 0) // DNS stays blocked
	mustDrop(t, "udp4", "192.168.10.20:9999", 0)

	// Clear LAN: both closed.
	if err := k.UpdateLAN(ctx, testTable, nil); err != nil {
		t.Fatal(err)
	}
	mustDrop(t, "udp4", "192.168.10.20:9999", 0)
	mustDrop(t, "udp4", "192.168.20.20:9999", 0)
}

func tableHandle(ctx context.Context, t *testing.T, r sysexec.Runner, table string) string {
	t.Helper()
	out, err := r.Run(ctx, "", "nft", "-a", "list", "table", "inet", table)
	if err != nil {
		t.Fatalf("nft -a list table %s: %v", table, err)
	}
	for _, line := range strings.Split(out, "\n") {
		if strings.Contains(line, "table inet "+table) {
			return strings.TrimSpace(line)
		}
	}
	t.Fatalf("handle not found for %s:\n%s", table, out)
	return ""
}

func TestNetnsInboundPeerHelper(t *testing.T) {
	if os.Getenv("MESHVPN_KS_PEER") == "" {
		t.Skip("peer helper only")
	}
	sc := bufio.NewScanner(os.Stdin)
	conns := map[string]net.Conn{}
	defer func() {
		for _, c := range conns {
			_ = c.Close()
		}
	}()
	write := func(s string) {
		_, _ = io.WriteString(os.Stdout, s+"\n")
	}
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) == 0 {
			continue
		}
		switch f[0] {
		case "SETUP":
			r := sysexec.Exec{}
			ctx := context.Background()
			peerVeth := f[1]
			for _, c := range [][]string{
				{"link", "set", "lo", "up"},
				{"addr", "add", "192.0.2.50/24", "dev", peerVeth},
				{"addr", "add", "203.0.113.50/24", "dev", peerVeth},
				{"-6", "addr", "add", "2001:db8::50/64", "dev", peerVeth, "nodad"},
				{"link", "set", peerVeth, "up"},
			} {
				if _, err := r.Run(ctx, "", "ip", c...); err != nil {
					write("ERR ip: " + err.Error())
					return
				}
			}
			write("OK")
		case "OPEN":
			c, err := net.DialTimeout("tcp", f[2], 500*time.Millisecond)
			if err != nil {
				write("ERR " + err.Error())
				continue
			}
			conns[f[1]] = c
			write("OK")
		case "ECHO":
			c, ok := conns[f[1]]
			if !ok {
				write("ERR no conn")
				continue
			}
			_ = c.SetDeadline(time.Now().Add(500 * time.Millisecond))
			msg := f[2]
			if _, err := io.WriteString(c, msg+"\n"); err != nil {
				write("ERR write " + err.Error())
				continue
			}
			line, err := bufio.NewReader(c).ReadString('\n')
			if err != nil {
				write("ERR read " + err.Error())
				continue
			}
			write("OK " + strings.TrimSpace(line))
		case "DIAL":
			c, err := net.DialTimeout("tcp", f[1], 500*time.Millisecond)
			if err != nil {
				write("ERR " + err.Error())
				continue
			}
			_ = c.SetDeadline(time.Now().Add(500 * time.Millisecond))
			msg := f[2]
			if _, err := io.WriteString(c, msg+"\n"); err != nil {
				_ = c.Close()
				write("ERR write " + err.Error())
				continue
			}
			line, err := bufio.NewReader(c).ReadString('\n')
			_ = c.Close()
			if err != nil {
				write("ERR read " + err.Error())
				continue
			}
			write("OK " + strings.TrimSpace(line))
		case "CLOSE":
			if c, ok := conns[f[1]]; ok {
				_ = c.Close()
				delete(conns, f[1])
			}
			write("OK")
		case "QUIT":
			write("OK")
			return
		}
	}
}

func startPeerNetns(t *testing.T, peerVeth string) (io.WriteCloser, *bufio.Scanner, func()) {
	t.Helper()
	cmd := exec.Command(os.Args[0], "-test.run=^TestNetnsInboundPeerHelper$", "-test.count=1") //nolint:gosec // re-exec of test binary
	cmd.Env = append(os.Environ(), "MESHVPN_KS_PEER=1")
	cmd.SysProcAttr = &syscall.SysProcAttr{Cloneflags: syscall.CLONE_NEWNET}
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	done := func() {
		_, _ = io.WriteString(stdin, "QUIT\n")
		_ = stdin.Close()
		_ = cmd.Wait()
	}
	sc := bufio.NewScanner(stdout)
	if _, err := (sysexec.Exec{}).Run(context.Background(), "", "ip", "link", "set", peerVeth, "netns", strconv.Itoa(cmd.Process.Pid)); err != nil {
		done()
		t.Fatalf("move %s to peer netns: %v", peerVeth, err)
	}
	if resp := peerCmd(t, stdin, sc, "SETUP "+peerVeth); resp != "OK" {
		done()
		t.Fatalf("peer setup: %s", resp)
	}
	return stdin, sc, done
}

func peerCmd(t *testing.T, in io.WriteCloser, out *bufio.Scanner, cmd string) string {
	t.Helper()
	if _, err := io.WriteString(in, cmd+"\n"); err != nil {
		t.Fatalf("peer write %q: %v", cmd, err)
	}
	if !out.Scan() {
		t.Fatalf("peer closed on %q (err=%v)", cmd, out.Err())
	}
	return out.Text()
}

func startEchoServer(t *testing.T, network, addr string) func() {
	t.Helper()
	ln, err := net.Listen(network, addr)
	if err != nil {
		t.Fatalf("listen %s %s: %v", network, addr, err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = c.Close() }()
				_, _ = io.Copy(c, c)
			}()
		}
	}()
	return func() { _ = ln.Close() }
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

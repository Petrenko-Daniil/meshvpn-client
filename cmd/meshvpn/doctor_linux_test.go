//go:build linux && !android

package main

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"meshvpn.local/client/platform/linux/session"
	"meshvpn.local/client/platform/linux/sysexec"
)

type fakeFileInfo struct{ mode os.FileMode }

func (f fakeFileInfo) Name() string       { return "tun" }
func (f fakeFileInfo) Size() int64        { return 0 }
func (f fakeFileInfo) Mode() os.FileMode  { return f.mode }
func (f fakeFileInfo) ModTime() time.Time { return time.Time{} }
func (f fakeFileInfo) IsDir() bool        { return false }
func (f fakeFileInfo) Sys() any           { return nil }

func TestDoctorLinuxCapEffAndTUNAndTools(t *testing.T) {
	capEff, err := parseCapEff("Name:\tmeshvpn\nCapPrm:\t0000000000001000\nCapEff:\t0000000000001000\n")
	if err != nil {
		t.Fatal(err)
	}
	if capEff&(1<<capNetAdminBit) == 0 {
		t.Fatalf("expected CAP_NET_ADMIN bit set in %#x", capEff)
	}

	charDev := func() (os.FileInfo, error) {
		return fakeFileInfo{mode: os.ModeDevice | os.ModeCharDevice}, nil
	}
	// Root + /dev/net/tun
	c := checkLinuxTUNAndPrivileges(func() int { return 0 }, nil, charDev)
	if c.Status != doctorOK {
		t.Fatalf("expected ok for root+tun, got %+v", c)
	}
	// Non-root with CAP_NET_ADMIN + /dev/net/tun
	c = checkLinuxTUNAndPrivileges(func() int { return 1000 }, func() (uint64, error) { return 1 << capNetAdminBit, nil }, charDev)
	if c.Status != doctorOK || !strings.Contains(c.Detail, "CAP_NET_ADMIN") {
		t.Fatalf("expected ok for CAP_NET_ADMIN+tun, got %+v", c)
	}
	// Non-root without cap, missing /dev/net/tun
	c = checkLinuxTUNAndPrivileges(
		func() int { return 1000 },
		func() (uint64, error) { return 0, nil },
		func() (os.FileInfo, error) { return nil, os.ErrNotExist },
	)
	if c.Status != doctorFail || c.Hint == "" || !strings.Contains(c.Detail, "CAP_NET_ADMIN") || !strings.Contains(c.Detail, "/dev/net/tun") {
		t.Fatalf("expected combined fail, got %+v", c)
	}

	// Tools present
	tc := checkLinuxTools(func(name string) (string, error) { return "/usr/sbin/" + name, nil })
	if tc.Status != doctorOK {
		t.Fatalf("expected tools ok, got %+v", tc)
	}
	// nft missing
	tc = checkLinuxTools(func(name string) (string, error) {
		if name == "nft" {
			return "", errors.New("not found")
		}
		return "/usr/sbin/" + name, nil
	})
	if tc.Status != doctorFail || tc.Hint == "" || !strings.Contains(tc.Detail, "nft") {
		t.Fatalf("expected nft fail, got %+v", tc)
	}
}

func procRouteHex(a, b, c, d byte) string {
	v := binary.NativeEndian.Uint32([]byte{a, b, c, d})
	return fmt.Sprintf("%08X", v)
}

func TestDoctorLinuxVPNConflict(t *testing.T) {
	hdr := "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT\n"
	zero := procRouteHex(0, 0, 0, 0)
	half := procRouteHex(128, 0, 0, 0)
	gw := procRouteHex(192, 0, 2, 1)
	cleanV4 := hdr + fmt.Sprintf("eth0\t%s\t%s\t0003\t0\t0\t100\t%s\t0\t0\t0\n", zero, gw, zero)
	cleanV6 := "00000000000000000000000000000000 00 00000000000000000000000000000000 00 fe800000000000000000000000000001 00000064 00000001 00000000 00000003 eth0\n"
	defaultRulesV4 := "0:\tfrom all lookup local\n32766:\tfrom all lookup main\n32767:\tfrom all lookup default\n"
	defaultRulesV6 := "0:\tfrom all lookup local\n32766:\tfrom all lookup main\n"

	makeFiles := func(v4, v6 string) func(string) ([]byte, error) {
		return func(path string) ([]byte, error) {
			switch path {
			case "/proc/net/route":
				return []byte(v4), nil
			case "/proc/net/ipv6_route":
				if v6 == "" {
					return nil, os.ErrNotExist
				}
				return []byte(v6), nil
			default:
				return nil, os.ErrNotExist
			}
		}
	}
	makeRunner := func(r4, r6 string, err4, err6 error) *sysexec.Fake {
		return &sysexec.Fake{Respond: func(c sysexec.Call) (string, error) {
			if c.Name != "ip" || len(c.Args) != 3 || c.Args[1] != "rule" || c.Args[2] != "show" {
				return "", fmt.Errorf("unexpected command: %s", c.String())
			}
			switch c.Args[0] {
			case "-4":
				return r4, err4
			case "-6":
				return r6, err6
			default:
				return "", fmt.Errorf("unexpected family: %v", c.Args)
			}
		}}
	}
	noTUN := func(string) bool { return false }

	// Clean host -> ok.
	c := checkLinuxVPNConflict(context.Background(), makeFiles(cleanV4, cleanV6), noTUN, makeRunner(defaultRulesV4, defaultRulesV6, nil, nil), session.DefaultTUN, false)
	if c.Status != doctorOK {
		t.Fatalf("expected ok on clean host, got %+v", c)
	}

	// Own MeshVPN TUN + own policy rules (including geo-split and monitor marks) -> ok.
	ownV4 := cleanV4 + fmt.Sprintf("%s\t%s\t%s\t0001\t0\t0\t50\t%s\t0\t0\t0\n", session.DefaultTUN, zero, zero, zero)
	ownRules := "0:\tfrom all lookup local\n" +
		"19795:\tfrom all fwmark 0x4d58 lookup main\n" +
		"19796:\tfrom all fwmark 0x4d57 lookup main\n" +
		"19797:\tfrom all lookup main suppress_prefixlength 0\n" +
		"19798:\tnot from all fwmark 0x4d56 lookup 19798\n" +
		"32766:\tfrom all lookup main\n32767:\tfrom all lookup default\n"
	c = checkLinuxVPNConflict(context.Background(), makeFiles(ownV4, cleanV6), func(iface string) bool { return iface == session.DefaultTUN }, makeRunner(ownRules, defaultRulesV6, nil, nil), session.DefaultTUN, true)
	if c.Status != doctorOK || !strings.Contains(c.Detail, "ignored") {
		t.Fatalf("expected ok ignoring own MeshVPN tunnel, got %+v", c)
	}

	// Narrow source/dest/iif rules and Tailscale bypass-to-main rules -> ok (no false positive).
	benignRules := "0:\tfrom all lookup local\n" +
		"5210:\tfrom all fwmark 0x80000/0xff0000 lookup main\n" +
		"5230:\tfrom all fwmark 0x80000/0xff0000 lookup default\n" +
		"32000:\tfrom 192.0.2.5 lookup 100\n" +
		"32001:\tfrom all to 198.51.100.0/24 lookup 101\n" +
		"32002:\tfrom all iif eth1 lookup 102\n" +
		"32766:\tfrom all lookup main\n32767:\tfrom all lookup default\n"
	c = checkLinuxVPNConflict(context.Background(), makeFiles(cleanV4, cleanV6), noTUN, makeRunner(benignRules, defaultRulesV6, nil, nil), session.DefaultTUN, false)
	if c.Status != doctorOK {
		t.Fatalf("expected ok for benign policy rules, got %+v", c)
	}

	// Another VPN owns split IPv4 default route (0.0.0.0/1 + 128.0.0.0/1) on tun0 -> warn, deduplicated, no IPs.
	splitV4 := cleanV4 +
		fmt.Sprintf("tun0\t%s\t%s\t0003\t0\t0\t0\t%s\t0\t0\t0\n", zero, gw, half) +
		fmt.Sprintf("tun0\t%s\t%s\t0003\t0\t0\t0\t%s\t0\t0\t0\n", half, gw, half)
	c = checkLinuxVPNConflict(context.Background(), makeFiles(splitV4, cleanV6), noTUN, makeRunner(defaultRulesV4, defaultRulesV6, nil, nil), session.DefaultTUN, false)
	if c.Status != doctorWarn || c.Hint == "" || !strings.Contains(c.Detail, "tun0") || !strings.Contains(c.Detail, "split default route") {
		t.Fatalf("expected tun0 split default route warn, got %+v", c)
	}
	if strings.Count(c.Detail, "tun0") != 1 {
		t.Fatalf("expected deduplicated tun0 message, got %q", c.Detail)
	}
	if strings.Contains(c.Detail, "192.0.2.1") || strings.Contains(c.Detail, "128.0.0.0") {
		t.Fatalf("leaked route IP in detail: %s", c.Detail)
	}

	// Custom interface name detected via sysfs TUN/WG callback + IPv6 default route.
	customV6 := "00000000000000000000000000000000 00 00000000000000000000000000000000 00 20010db8000000000000000000000001 00000064 00000001 00000000 00000003 meta\n"
	c = checkLinuxVPNConflict(context.Background(), makeFiles(cleanV4, customV6), func(iface string) bool { return iface == "meta" }, makeRunner(defaultRulesV4, defaultRulesV6, nil, nil), session.DefaultTUN, false)
	if c.Status != doctorWarn || !strings.Contains(c.Detail, "meta") || !strings.Contains(c.Detail, "IPv6") {
		t.Fatalf("expected warn for sysfs-detected meta IPv6 default route, got %+v", c)
	}
	if strings.Contains(c.Detail, "2001") {
		t.Fatalf("leaked IPv6 address in detail: %s", c.Detail)
	}

	// Conflicting policy rules (wg-quick, Tailscale, Clash/sing-box).
	conflictRules := "0:\tfrom all lookup local\n" +
		"5250:\tfrom all fwmark 0x80000/0xff0000 unreachable\n" +
		"5270:\tfrom all lookup 52\n" +
		"9000:\tfrom all fwmark 0x1 lookup 2022\n" +
		"32764:\tfrom all lookup main suppress_prefixlength 0\n" +
		"32765:\tnot from all fwmark 0xca6c lookup 51820\n" +
		"32766:\tfrom all lookup main\n32767:\tfrom all lookup default\n"
	c = checkLinuxVPNConflict(context.Background(), makeFiles(cleanV4, cleanV6), noTUN, makeRunner(conflictRules, defaultRulesV6, nil, nil), session.DefaultTUN, false)
	if c.Status != doctorWarn || c.Hint == "" || !strings.Contains(c.Detail, "policy routing rule") || !strings.Contains(c.Detail, "+2 more") {
		t.Fatalf("expected policy rule conflict warn with truncation, got %+v", c)
	}
	if strings.Contains(c.Detail, "0x80000") || strings.Contains(c.Detail, "0xca6c") {
		t.Fatalf("unexpected raw rule text in detail: %s", c.Detail)
	}

	// IPv6 address family unsupported is ignored on IPv4-only hosts.
	c = checkLinuxVPNConflict(context.Background(), makeFiles(cleanV4, ""), noTUN, makeRunner(defaultRulesV4, "", nil, errors.New("Address family not supported by protocol")), session.DefaultTUN, false)
	if c.Status != doctorOK {
		t.Fatalf("expected ok when IPv6 is disabled, got %+v", c)
	}

	// Route conflict still warns even if ip rule fails.
	tunV4 := cleanV4 + fmt.Sprintf("wg0\t%s\t%s\t0003\t0\t0\t0\t%s\t0\t0\t0\n", zero, gw, zero)
	c = checkLinuxVPNConflict(context.Background(), makeFiles(tunV4, ""), noTUN, makeRunner("", "", errors.New("ip failed"), nil), session.DefaultTUN, false)
	if c.Status != doctorWarn || !strings.Contains(c.Detail, "wg0") {
		t.Fatalf("expected wg0 warn despite ip rule error, got %+v", c)
	}

	// Clean routes + failed ip rule -> skip (incomplete).
	c = checkLinuxVPNConflict(context.Background(), makeFiles(cleanV4, ""), noTUN, makeRunner("", "", errors.New("ip failed"), nil), session.DefaultTUN, false)
	if c.Status != doctorSkip {
		t.Fatalf("expected skip when rules cannot be read, got %+v", c)
	}

	// Both unreadable -> skip.
	unreadable := func(string) ([]byte, error) { return nil, errors.New("permission denied") }
	c = checkLinuxVPNConflict(context.Background(), unreadable, noTUN, makeRunner("", "", errors.New("ip failed"), errors.New("ip failed")), session.DefaultTUN, false)
	if c.Status != doctorSkip {
		t.Fatalf("expected skip when neither routes nor rules can be read, got %+v", c)
	}

	// Interface name heuristics avoid false positives on regular NICs.
	for _, yes := range []string{"tun0", "tap0", "utun3", "wg0", "wg-mullvad", "awg0", "tailscale0", "nordlynx", "CloudflareWARP", "zt12345678", "sing-tun", "mihomo0"} {
		if !isVPNIface(yes, nil) {
			t.Errorf("expected isVPNIface(%q) = true", yes)
		}
	}
	for _, no := range []string{"eth0", "enp3s0", "wlan0", "docker0", "br-12345", "vethabc", "single0", "tuna"} {
		if isVPNIface(no, nil) {
			t.Errorf("expected isVPNIface(%q) = false", no)
		}
	}
}

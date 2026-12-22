//go:build linux && !android

package routes

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"strings"
	"testing"

	"meshvpn.local/client/platform"
)

func routeHex(ip string) string {
	b := netip.MustParseAddr(ip).As4()
	return fmt.Sprintf("%08X", binary.NativeEndian.Uint32(b[:]))
}

func TestParseDefaultGateway(t *testing.T) {
	table := strings.Join([]string{
		"Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT",
		"lo\t00000000\t" + routeHex("127.0.0.1") + "\t0003\t0\t0\t0\t00000000\t0\t0\t0",
		"mvtun0\t00000000\t" + routeHex("198.18.0.2") + "\t0003\t0\t0\t1\t00000000\t0\t0\t0",
		"wlan0\t00000000\t" + routeHex("192.168.1.1") + "\t0003\t0\t0\t600\t00000000\t0\t0\t0",
		"eth0\t00000000\t" + routeHex("10.0.0.1") + "\t0003\t0\t0\t100\t00000000\t0\t0\t0",
		"wlan1\t00000000\t" + routeHex("172.16.0.1") + "\t0002\t0\t0\t10\t00000000\t0\t0\t0",
		"eth0\t0000000A\t00000000\t0001\t0\t0\t100\t00FFFFFF\t0\t0\t0",
	}, "\n") + "\n"

	gw, err := ParseDefaultGateway(strings.NewReader(table), "mvtun0")
	if err != nil {
		t.Fatal(err)
	}
	want := platform.Gateway{
		Iface:   "eth0",
		NextHop: netip.MustParseAddr("10.0.0.1"),
		Metric:  100,
		Present: true,
	}
	if gw != want {
		t.Fatalf("got %+v, want %+v", gw, want)
	}

	// Same interface, different gateway IP must produce a different Gateway value.
	table2 := strings.Join([]string{
		"Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT",
		"wlan0\t00000000\t" + routeHex("192.168.2.1") + "\t0003\t0\t0\t600\t00000000\t0\t0\t0",
	}, "\n") + "\n"
	table1 := strings.Join([]string{
		"Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT",
		"wlan0\t00000000\t" + routeHex("192.168.1.1") + "\t0003\t0\t0\t600\t00000000\t0\t0\t0",
	}, "\n") + "\n"
	g1, err := ParseDefaultGateway(strings.NewReader(table1), "mvtun0")
	if err != nil {
		t.Fatal(err)
	}
	g2, err := ParseDefaultGateway(strings.NewReader(table2), "mvtun0")
	if err != nil {
		t.Fatal(err)
	}
	if g1 == g2 {
		t.Fatalf("expected gateway IP change on same iface to differ: %+v", g1)
	}

	// Point-to-point / dev-only default route (gateway 00000000, RTF_UP).
	p2p := "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\n" +
		"ppp0\t00000000\t00000000\t0001\t0\t0\t50\t00000000\n"
	gp, err := ParseDefaultGateway(strings.NewReader(p2p), "mvtun0")
	if err != nil {
		t.Fatal(err)
	}
	if !gp.Present || gp.Iface != "ppp0" || gp.NextHop != netip.IPv4Unspecified() || gp.Metric != 50 {
		t.Fatalf("unexpected p2p gateway: %+v", gp)
	}

	// No default route outside TUN.
	none := "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\n" +
		"mvtun0\t00000000\t" + routeHex("198.18.0.2") + "\t0003\t0\t0\t1\t00000000\n"
	gn, err := ParseDefaultGateway(strings.NewReader(none), "mvtun0")
	if err != nil {
		t.Fatal(err)
	}
	if gn.Present {
		t.Fatalf("expected Present=false, got %+v", gn)
	}
}

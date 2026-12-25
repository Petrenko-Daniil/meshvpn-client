package netcfg

import (
	"context"
	"net/netip"
	"slices"
	"testing"

	"meshvpn.local/client/platform/linux/sysexec"
)

// noHostProbe stubs the OS route query so the test never reads the host
// routing table: the route is reported present, so a netsh failure with
// unrecognised output surfaces as an error.
func noHostProbe(t *testing.T) {
	t.Helper()
	t.Cleanup(SetRouteAbsentProbe(func(Route) (bool, error) { return false, nil }))
}

func TestDefaultGateway(t *testing.T) {
	gw := netip.MustParseAddr("192.168.1.1")
	ifs := []Interface{
		{Name: "MVTUN0", Index: 9, Up: true, Gateway: netip.MustParseAddr("198.18.0.2"), Metric: 1},
		{Name: "Loopback Pseudo-Interface 1", Index: 1, Up: true, Loopback: true, Gateway: netip.MustParseAddr("10.0.0.1"), Metric: 1},
		{Name: "loopback-gw", Index: 2, Up: true, Gateway: netip.MustParseAddr("127.0.0.1"), Metric: 2},
		{Name: "down", Index: 3, Up: false, Gateway: netip.MustParseAddr("10.0.0.1"), Metric: 2},
		{Name: "no-gw", Index: 4, Up: true, Metric: 3},
		{Name: "Wi-Fi", Index: 7, Up: true, Gateway: gw, Metric: 35},
		{Name: "Ethernet", Index: 5, Up: true, Gateway: netip.MustParseAddr("10.1.0.1"), Metric: 50},
	}
	got, err := DefaultGateway(ifs, "mvtun0")
	if err != nil || got.Name != "Wi-Fi" || got.Gateway != gw {
		t.Fatalf("got %+v %v", got, err)
	}
	if _, err := DefaultGateway(ifs[:5], "mvtun0"); err == nil {
		t.Fatal("no gateway accepted")
	}
	cg := CurrentGateway(ifs, "mvtun0")
	if !cg.Present || cg.IfIndex != 7 || cg.Iface != "Wi-Fi" || cg.NextHop != gw || cg.Metric != 35 {
		t.Fatalf("CurrentGateway: %+v", cg)
	}
	if CurrentGateway(ifs[:5], "mvtun0").Present {
		t.Fatal("expected Present=false when no gateway exists")
	}
	if i, err := Find(ifs, "ethernet"); err != nil || i.Index != 5 {
		t.Fatalf("find: %+v %v", i, err)
	}
}

func TestLocalLAN(t *testing.T) {
	p := netip.MustParsePrefix
	ifs := []Interface{
		{Name: "Loopback", Up: true, Loopback: true, Prefixes: []netip.Prefix{p("10.0.0.1/8")}},
		{Name: "MVTUN0", Up: true, Prefixes: []netip.Prefix{p("192.168.99.1/24")}},
		{Name: "Down", Up: false, Prefixes: []netip.Prefix{p("172.16.0.1/16")}},
		{Name: "Wi-Fi", Up: true, Prefixes: []netip.Prefix{
			p("192.168.10.5/24"),
			p("203.0.113.5/24"), // public, ignored
			p("fe80::1/64"),
		}},
		{Name: "Ethernet", Up: true, Prefixes: []netip.Prefix{
			p("10.20.0.4/16"),
			p("192.168.10.9/24"), // duplicate after mask
		}},
	}
	got := LocalLAN(ifs, "mvtun0")
	want := []netip.Prefix{
		p("10.20.0.0/16"),
		p("192.168.10.0/24"),
		p("fe80::/64"),
	}
	if !slices.Equal(got, want) {
		t.Fatalf("LocalLAN = %v, want %v", got, want)
	}
}

func TestRouteCommands(t *testing.T) {
	noHostProbe(t)
	f := &sysexec.Fake{Respond: func(c sysexec.Call) (string, error) {
		if c.Args[2] == "delete" {
			return "", &sysexec.ExitError{Cmd: c.String(), Code: 1, Stderr: "Element not found."}
		}
		return "", nil
	}}
	r := Route{Prefix: netip.MustParsePrefix("192.0.2.10/32"), IfIndex: 7, NextHop: netip.MustParseAddr("192.168.1.1")}
	ctx := context.Background()
	if err := AddRoute(ctx, f, r); err != nil {
		t.Fatal(err)
	}
	if err := DeleteRoute(ctx, f, r); err != nil {
		t.Fatalf("absent route is an error: %v", err)
	}
	want := []string{
		"netsh interface ipv4 delete route prefix=192.0.2.10/32 interface=7 nexthop=192.168.1.1 store=active",
		"netsh interface ipv4 add route prefix=192.0.2.10/32 interface=7 nexthop=192.168.1.1 metric=0 store=active",
		"netsh interface ipv4 delete route prefix=192.0.2.10/32 interface=7 nexthop=192.168.1.1 store=active",
	}
	got := f.Lines()
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("call %d: %s\nwant %s", i, got[i], want[i])
		}
	}
	if AddRoute(ctx, f, Route{Prefix: netip.MustParsePrefix("2001:db8::/32"), IfIndex: 1, NextHop: netip.IPv6Unspecified()}) == nil {
		t.Fatal("IPv6 route accepted")
	}
	if SetDNS(ctx, f, 0, netip.MustParseAddr("198.18.0.3")) == nil {
		t.Fatal("interface 0 accepted")
	}
	if SetDNS(ctx, f, 7, netip.IPv4Unspecified()) == nil {
		t.Fatal("unspecified DNS address accepted")
	}
	if ClearDNS(ctx, f, 0) == nil {
		t.Fatal("ClearDNS interface 0 accepted")
	}
	if SetMetric(ctx, f, 0, 1) == nil {
		t.Fatal("SetMetric interface 0 accepted")
	}
	if SetMetric(ctx, f, 7, -1) == nil {
		t.Fatal("SetMetric negative metric accepted")
	}
}

func TestDeleteRouteToleratesStdoutNotFound(t *testing.T) {
	noHostProbe(t)
	r := Route{Prefix: netip.MustParsePrefix("192.0.2.10/32"), IfIndex: 7, NextHop: netip.MustParseAddr("192.168.1.1")}
	for name, stdout := range map[string]string{
		"element_not_found":    "Element not found.\r\n",
		"cannot_find_file":     "The system cannot find the file specified.\r\n",
		"ru_element_not_found": "Элемент не найден.\r\n",
		"ru_cannot_find_file":  "Не удается найти указанный файл.\r\n",
		"ru_cannot_find_yo":    "Не удаётся найти указанный файл.\r\n",
		"uk_element_not_found": "Елемент не знайдено.\r\n",
		"uk_cannot_find_file":  "Не вдається знайти вказаний файл.\r\n",
	} {
		t.Run(name, func(t *testing.T) {
			f := &sysexec.Fake{Respond: func(c sysexec.Call) (string, error) {
				return stdout, &sysexec.ExitError{Cmd: c.String(), Code: 1}
			}}
			if err := DeleteRoute(context.Background(), f, r); err != nil {
				t.Fatalf("stdout %q treated as error: %v", stdout, err)
			}
		})
	}
	f := &sysexec.Fake{Respond: func(c sysexec.Call) (string, error) {
		return "Access is denied.\r\n", &sysexec.ExitError{Cmd: c.String(), Code: 1}
	}}
	if err := DeleteRoute(context.Background(), f, r); err == nil {
		t.Fatal("non-absent error swallowed")
	}
}

func TestDeleteRouteChecksAbsenceOnUnrecognizedLocalizedError(t *testing.T) {
	r := Route{Prefix: netip.MustParsePrefix("192.0.2.10/32"), IfIndex: 7, NextHop: netip.MustParseAddr("192.168.1.1")}
	orig := checkRouteAbsent
	t.Cleanup(func() { checkRouteAbsent = orig })

	garbled := &sysexec.Fake{Respond: func(c sysexec.Call) (string, error) {
		// Simulates CP866/unknown OEM codepage output from netsh.
		return "\x9d\xa5 \xad\xa0\xa9\xa4\xa5\xad.\r\n", &sysexec.ExitError{Cmd: c.String(), Code: 1}
	}}
	checkRouteAbsent = func(got Route) (bool, error) {
		if got != r {
			t.Fatalf("checkRouteAbsent got %v, want %v", got, r)
		}
		return true, nil
	}
	if err := DeleteRoute(context.Background(), garbled, r); err != nil {
		t.Fatalf("expected nil when route is verified absent, got: %v", err)
	}

	checkRouteAbsent = func(Route) (bool, error) { return false, nil }
	if err := DeleteRoute(context.Background(), garbled, r); err == nil {
		t.Fatal("expected error when route is still present")
	}
}

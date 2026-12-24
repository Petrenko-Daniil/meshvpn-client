//go:build windows

package netcfg

import (
	"context"
	"encoding/binary"
	"errors"
	"net/netip"
	"testing"

	"golang.org/x/sys/windows"

	"meshvpn.local/client/platform/linux/sysexec"
)

func TestRouteRowAndNotFound(t *testing.T) {
	r := Route{
		Prefix:  netip.MustParsePrefix("192.0.2.10/32"),
		IfIndex: 7,
		NextHop: netip.MustParseAddr("192.168.1.1"),
	}
	row := routeRow(r)
	if row.InterfaceIndex != 7 {
		t.Fatalf("InterfaceIndex = %d, want 7", row.InterfaceIndex)
	}
	if row.DestinationPrefix.Prefix.Family != windows.AF_INET {
		t.Fatalf("DestinationPrefix family = %d, want AF_INET", row.DestinationPrefix.Prefix.Family)
	}
	if row.DestinationPrefix.PrefixLength != 32 {
		t.Fatalf("PrefixLength = %d, want 32", row.DestinationPrefix.PrefixLength)
	}
	wantDst := binary.NativeEndian.Uint32([]byte{192, 0, 2, 10})
	if row.DestinationPrefix.Prefix.Data[0] != wantDst {
		t.Fatalf("dst addr = %#x, want %#x", row.DestinationPrefix.Prefix.Data[0], wantDst)
	}
	wantHop := binary.NativeEndian.Uint32([]byte{192, 168, 1, 1})
	if row.NextHop.Family != windows.AF_INET || row.NextHop.Data[0] != wantHop {
		t.Fatalf("NextHop = %+v, want family=AF_INET addr=%#x", row.NextHop, wantHop)
	}
	if !isWindowsNotFound(windows.ERROR_NOT_FOUND) {
		t.Fatal("ERROR_NOT_FOUND not treated as absent")
	}
	if !isWindowsNotFound(windows.ERROR_FILE_NOT_FOUND) {
		t.Fatal("ERROR_FILE_NOT_FOUND not treated as absent")
	}
	if isWindowsNotFound(windows.ERROR_ACCESS_DENIED) {
		t.Fatal("ERROR_ACCESS_DENIED treated as absent")
	}
	if !isExecRunner(sysexec.Exec{}) {
		t.Fatal("sysexec.Exec value not recognized")
	}
	if !isExecRunner(&sysexec.Exec{}) {
		t.Fatal("*sysexec.Exec pointer not recognized")
	}
	var nilExec *sysexec.Exec
	if isExecRunner(nilExec) || isExecRunner(&sysexec.Fake{}) {
		t.Fatal("nil *sysexec.Exec or Fake recognized as Exec")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := deleteRouteNative(ctx, r); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled deleteRouteNative = %v, want context.Canceled", err)
	}
}

//go:build windows

package netcfg

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"unsafe"

	"golang.org/x/sys/windows"

	"meshvpn.local/client/platform/linux/sysexec"
)

var (
	iphlpapi                  = windows.NewLazySystemDLL("iphlpapi.dll")
	procDeleteIPForwardEntry2 = iphlpapi.NewProc("DeleteIpForwardEntry2")
)

func init() {
	checkRouteAbsent = routeAbsentNative
}

func isExecRunner(run sysexec.Runner) bool {
	switch r := run.(type) {
	case sysexec.Exec:
		return true
	case *sysexec.Exec:
		return r != nil
	default:
		return false
	}
}

func ipv4SockaddrInet(addr netip.Addr) windows.RawSockaddrInet {
	b := addr.As4()
	return windows.RawSockaddrInet{
		Family: windows.AF_INET,
		Data:   [6]uint32{binary.NativeEndian.Uint32(b[:])},
	}
}

func routeRow(r Route) windows.MibIpForwardRow2 {
	p := r.Prefix.Masked()
	return windows.MibIpForwardRow2{
		InterfaceIndex: uint32(r.IfIndex), //nolint:gosec // validated > 0
		DestinationPrefix: windows.IpAddressPrefix{
			Prefix:       ipv4SockaddrInet(p.Addr()),
			PrefixLength: uint8(p.Bits()), //nolint:gosec // IPv4 prefix 0..32
		},
		NextHop: ipv4SockaddrInet(r.NextHop),
	}
}

func isWindowsNotFound(err error) bool {
	return errors.Is(err, windows.ERROR_NOT_FOUND) || errors.Is(err, windows.ERROR_FILE_NOT_FOUND)
}

func routeAbsentNative(r Route) (bool, error) {
	row := routeRow(r)
	err := windows.GetIpForwardEntry2(&row)
	if err == nil {
		return false, nil
	}
	if isWindowsNotFound(err) {
		return true, nil
	}
	return false, fmt.Errorf("netcfg: GetIpForwardEntry2 %s: %w", r, err)
}

// deleteRouteNative removes r through IP Helper API (GetIpForwardEntry2 +
// DeleteIpForwardEntry2), avoiding localized netsh output parsing and OEM
// codepage issues on non-English Windows.
func deleteRouteNative(ctx context.Context, r Route) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	row := routeRow(r)
	if err := windows.GetIpForwardEntry2(&row); err != nil {
		if isWindowsNotFound(err) {
			return nil
		}
		return fmt.Errorf("netcfg: GetIpForwardEntry2 %s: %w", r, err)
	}
	r0, _, _ := procDeleteIPForwardEntry2.Call(uintptr(unsafe.Pointer(&row))) //nolint:gosec // G103: Win32 IP Helper API
	if r0 == 0 {
		return nil
	}
	err := windows.Errno(r0)
	if isWindowsNotFound(err) {
		return nil
	}
	return fmt.Errorf("netcfg: DeleteIpForwardEntry2 %s: %w", r, err)
}

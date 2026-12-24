//go:build windows

//nolint:gosec // G103: GetAdaptersAddresses fills a C structure list in a byte buffer.
package netcfg

import (
	"errors"
	"fmt"
	"net/netip"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Interfaces lists the adapters with their IPv4 index, LUID, state, first
// IPv4 gateway and IPv4 metric (GetAdaptersAddresses).
func Interfaces() ([]Interface, error) {
	size := uint32(15 * 1024)
	var buf []byte
	for range 4 {
		buf = make([]byte, size)
		err := windows.GetAdaptersAddresses(windows.AF_UNSPEC,
			windows.GAA_FLAG_INCLUDE_GATEWAYS|windows.GAA_FLAG_SKIP_ANYCAST|windows.GAA_FLAG_SKIP_MULTICAST,
			0, (*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0])), &size)
		if err == nil {
			return parse((*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0]))), nil
		}
		if !errors.Is(err, windows.ERROR_BUFFER_OVERFLOW) {
			return nil, fmt.Errorf("netcfg: GetAdaptersAddresses: %w", err)
		}
		if size == 0 {
			return nil, errors.New("netcfg: GetAdaptersAddresses: zero required buffer size")
		}
	}
	return nil, errors.New("netcfg: GetAdaptersAddresses: buffer keeps growing")
}

func parse(a *windows.IpAdapterAddresses) []Interface {
	var out []Interface
	for ; a != nil; a = a.Next {
		i := Interface{
			Name:     windows.UTF16PtrToString(a.FriendlyName),
			Index:    int(a.IfIndex),
			LUID:     a.Luid,
			Up:       a.OperStatus == windows.IfOperStatusUp,
			Loopback: a.IfType == windows.IF_TYPE_SOFTWARE_LOOPBACK,
			Metric:   a.Ipv4Metric,
		}
		for g := a.FirstGatewayAddress; g != nil; g = g.Next {
			if g.Address.Sockaddr == nil {
				continue
			}
			sa, err := g.Address.Sockaddr.Sockaddr()
			if err != nil {
				continue
			}
			if v4, ok := sa.(*syscall.SockaddrInet4); ok {
				addr := netip.AddrFrom4(v4.Addr)
				if addr.IsUnspecified() || addr.IsLoopback() {
					continue
				}
				i.Gateway = addr
				break
			}
		}
		for u := a.FirstUnicastAddress; u != nil; u = u.Next {
			if u.Address.Sockaddr == nil {
				continue
			}
			sa, err := u.Address.Sockaddr.Sockaddr()
			if err != nil {
				continue
			}
			var addr netip.Addr
			switch v := sa.(type) {
			case *syscall.SockaddrInet4:
				addr = netip.AddrFrom4(v.Addr)
			case *syscall.SockaddrInet6:
				addr = netip.AddrFrom16(v.Addr)
			default:
				continue
			}
			bits := int(u.OnLinkPrefixLength)
			if bits < 0 || bits > addr.BitLen() {
				continue
			}
			i.Prefixes = append(i.Prefixes, netip.PrefixFrom(addr, bits).Masked())
		}
		out = append(out, i)
	}
	return out
}

package platform

import (
	"net/netip"
	"slices"
)

// DefaultLAN lists private and link-local ranges used to bound automatic LAN
// allow-lists so public interface subnets are never opened wholesale.
var DefaultLAN = []netip.Prefix{
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("fc00::/7"),
	netip.MustParsePrefix("fe80::/10"),
}

// LocalLAN returns the masked prefixes of the given interface addresses that
// lie in private or link-local ranges, sorted and deduplicated. The caller
// passes the addresses of every interface except loopback and the TUN.
func LocalLAN(addrs []netip.Prefix) []netip.Prefix {
	var out []netip.Prefix
	for _, a := range addrs {
		p := a.Masked()
		if !p.IsValid() {
			continue
		}
		for _, r := range DefaultLAN {
			if r.Bits() <= p.Bits() && r.Contains(p.Addr()) {
				out = append(out, p)
				break
			}
		}
	}
	slices.SortFunc(out, func(a, b netip.Prefix) int {
		if r := a.Addr().Compare(b.Addr()); r != 0 {
			return r
		}
		return a.Bits() - b.Bits()
	})
	return slices.Compact(out)
}

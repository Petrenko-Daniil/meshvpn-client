// Package platform is the OS-neutral contract of `meshvpn up/down`
// (docs/CLIENT.md §11, §12). Each OS implements it in its own subtree:
// client/platform/linux (nftables, policy routing, systemd-resolved) and
// client/platform/windows (WFP, host routes, interface DNS, a service).
package platform

import (
	"context"
	"net/netip"
)

// Gateway identifies the active physical IPv4 default gateway outside the
// TUN (used to detect network switches such as Wi-Fi roam or DHCP renewal).
type Gateway struct {
	IfIndex int
	Iface   string
	NextHop netip.Addr
	Metric  uint32
	Present bool
}

// Session is the leak-proof system state of one `meshvpn up`, applied in
// this order:
//
//	Lock    kill switch, before any network action; it survives the
//	        process (a crash or kill -9 leaves the network closed)
//	        ... the engine creates the TUN ...
//	Attach  routing into the TUN, then the system resolver
//	Detach  resolver and routing removed; the kill switch stays
//	Unlock  kill switch removed: only on a clean stop
//
// A failure after Lock leaves the kill switch in place (fail-closed) until
// the OS's Down (`meshvpn down`) or a new Lock, which takes the state over
// atomically.
type Session interface {
	Lock(ctx context.Context) error
	Attach(ctx context.Context) error
	Detach(ctx context.Context) error
	Unlock(ctx context.Context) error
}

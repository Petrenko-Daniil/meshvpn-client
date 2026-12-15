// Package linux is the leak-proof system layer of the Linux client
// (docs/CLIENT.md §11): the nftables kill switch, policy routing into the
// TUN, DNS through the tunnel and the IPv6 policy.
//
// Everything that touches the system goes through sysexec.Runner, so unit
// tests run without root. The subpackages are:
//
//   - sysexec: the Runner interface, the exec-based runner and a fake;
//   - killswitch: the nft table that survives the process (fail-closed);
//   - routes: fwmark-based policy routing of everything except the engine's
//     own outer sockets into the TUN;
//   - dns: systemd-resolved per-link DNS for the TUN.
//
// Outer sockets of the engine (the sockets to entry endpoints) are identified
// by a firewall mark (SO_MARK) that the engine sets on its dials. The same
// mark drives policy routing (marked packets bypass the TUN, which prevents
// the routing loop) and the kill switch (only marked packets may reach the
// entry endpoints outside the TUN). A mark is chosen over cgroup or uid
// matching because the engine and the agent are one process (ADR-0023), so a
// cgroup or uid cannot tell the engine's outer sockets from any other socket
// the process opens, while a mark is set per socket by the dialer.
package linux

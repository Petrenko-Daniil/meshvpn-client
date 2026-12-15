// Package windows is the leak-proof system layer of the Windows client
// (docs/CLIENT.md §11), the counterpart of client/platform/linux behind the
// same platform.Session contract. The subpackages are:
//
//   - wfp: the kill switch as persistent Windows Filtering Platform
//     filters (the plan is OS-neutral and golden-tested; installing it is
//     windows-only);
//   - netcfg: host routes, split default routes into the TUN and the TUN's
//     DNS server, rendered as netsh commands through sysexec.Runner, plus
//     the windows-only adapter inspector;
//   - session: Lock/Attach/Detach/Unlock/Down over injected interfaces, so
//     that the order and the crash semantics are unit-tested on Linux;
//   - service: the Windows service (install/uninstall/start/stop and the
//     SCM handler that runs `meshvpn up`).
//
// The TUN is wintun, created by the engine's sing-tun stack (the driver DLL
// is embedded there); this layer never creates or deletes it.
//
// Linux tells the engine's outer sockets apart by a firewall mark. Windows
// has no per-socket mark, so the two jobs of the mark are done separately:
// routing past the TUN by /32 host routes to the entry endpoints via the
// physical default gateway, and the kill switch exception by a WFP filter
// that matches the client executable (ALE app id) AND the endpoint address,
// port and protocol. As on Linux, the engine and the agent are one process,
// so nothing else this process dials can leave outside the tunnel.
package windows

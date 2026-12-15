// Package client is the root of the MeshVPN native client module for Linux
// and Windows (docs/adr/0014-platform-priorities.md). Portable logic lives in
// agent/; OS-specific adapters (TUN, DNS, kill switch, autostart) live in
// platform/<os>/ behind interfaces.
package client

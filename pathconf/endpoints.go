package pathconf

import (
	"encoding/json"
	"fmt"
	"net/netip"

	"meshvpn.local/core/path"
)

// Endpoint is an entry address that the engine dials outside the tunnel.
// The kill switch lets only these (with the engine's fwmark) leave by the
// physical link.
type Endpoint struct {
	Addr  netip.Addr
	Port  uint16
	Proto string // "tcp" or "udp"
}

// hopAddr is the part of a sing-box outbound that says where it dials.
type hopAddr struct {
	Type        string   `json:"type"`
	Server      string   `json:"server"`
	ServerPort  uint16   `json:"server_port"`
	ServerPorts []string `json:"server_ports"`
	// Peers are the remote peers of a WireGuard endpoint hop.
	Peers []struct {
		Address string `json:"address"`
		Port    uint16 `json:"port"`
	} `json:"peers"`
	Transport *struct {
		Type string `json:"type"`
	} `json:"transport"`
}

// protosOf returns the L4 protocols an outbound type dials its server with.
func protosOf(h hopAddr) []string {
	switch h.Type {
	case "hysteria", "hysteria2", "tuic", "wireguard":
		return []string{"udp"}
	case "shadowsocks":
		return []string{"tcp", "udp"}
	}
	if h.Transport != nil && h.Transport.Type == "quic" {
		return []string{"udp"}
	}
	return []string{"tcp"}
}

// Endpoints returns the entry endpoints of every path, in file order with
// duplicates removed. Entries must be IP literals with a fixed port: under
// the kill switch there is no DNS outside the tunnel (docs/CLIENT.md
// §11.2) and port ranges cannot be allowed exactly.
func (f *File) Endpoints() ([]Endpoint, error) {
	var out []Endpoint
	seen := map[Endpoint]bool{}
	for _, p := range f.Paths {
		var h hopAddr
		if err := json.Unmarshal(p.Outbound, &h); err != nil {
			return nil, fmt.Errorf("pathconf: path %q: %w", p.ID, err)
		}
		if h.Type == "wireguard" {
			if len(h.Peers) != 1 {
				return nil, fmt.Errorf("pathconf: path %q: wireguard hop needs exactly one peer", p.ID)
			}
			h.Server, h.ServerPort = h.Peers[0].Address, h.Peers[0].Port
		}
		addr, err := netip.ParseAddr(h.Server)
		if err != nil {
			return nil, fmt.Errorf("pathconf: path %q: server %q must be an IP address", p.ID, h.Server)
		}
		if len(h.ServerPorts) > 0 || h.ServerPort == 0 {
			return nil, fmt.Errorf("pathconf: path %q: needs one server_port (no port ranges)", p.ID)
		}
		for _, proto := range protosOf(h) {
			e := Endpoint{Addr: addr.Unmap(), Port: h.ServerPort, Proto: proto}
			if !seen[e] {
				seen[e] = true
				out = append(out, e)
			}
		}
	}
	return out, nil
}

// MarkedResolver is Resolve with routing_mark set on every hop dialed from
// this device, so that its sockets carry the fwmark that policy routing
// sends past the TUN and the kill switch lets out.
func (f *File) MarkedResolver(mark uint32) func(path.PathSpec) ([]json.RawMessage, error) {
	return func(spec path.PathSpec) ([]json.RawMessage, error) {
		hops, err := f.Resolve(spec)
		if err != nil || mark == 0 {
			return hops, err
		}
		var obj map[string]json.RawMessage
		if err := json.Unmarshal(hops[0], &obj); err != nil {
			return nil, fmt.Errorf("pathconf: path %q: %w", spec.ID, err)
		}
		obj["routing_mark"] = json.RawMessage(fmt.Sprintf("%d", mark))
		raw, err := json.Marshal(obj)
		if err != nil {
			return nil, err
		}
		out := append([]json.RawMessage{raw}, hops[1:]...)
		return out, nil
	}
}

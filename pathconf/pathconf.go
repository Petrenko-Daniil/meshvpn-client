// Package pathconf is the client path config v0: a JSON file that lists
// candidate paths with ready sing-box outbounds. It is temporary until the
// client builds paths from its ClientView; the file contains
// credentials and must live outside the repository.
package pathconf

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
	"time"

	"meshvpn.local/core/path"
)

// Version is the only supported file version.
const Version = 0

// File is the whole config.
type File struct {
	Version int     `json:"version"`
	Probe   Probe   `json:"probe"`
	Paths   []Entry `json:"paths"`
}

// Probe is where path probes go through a path (host:port as seen from
// the exit) and which request paths they use.
type Probe struct {
	Target    string `json:"target"`
	LightPath string `json:"light_path,omitempty"` // default /generate_204
	DeepPath  string `json:"deep_path,omitempty"`  // fmt pattern with one %d; default /bytes?n=%d
}

// Entry is one path: a single hop to the entry, or a two-hop chain when
// Exit names another node (the entry sends the path's traffic on to the
// exit over the node overlay; the client dials only the entry).
type Entry struct {
	ID    path.PathID `json:"id"`
	Entry string      `json:"entry"` // logical node id of the entry, never an address
	// Exit is the logical node id of the exit of a two-hop chain; empty
	// (or equal to Entry) means the entry is the exit.
	Exit string `json:"exit,omitempty"`
	// Probe overrides File.Probe.Target for this path (host:port): a chain
	// probes its own exit's probe sink end to end.
	Probe     string `json:"probe,omitempty"`
	Transport string `json:"transport"` // transport profile id; the fixture ids (Tr*) are checked against Outbound
	PriorMS   int    `json:"prior_ms"`
	UDP       bool   `json:"udp"`
	Warm      bool   `json:"warm,omitempty"`
	// Outbound is the sing-box outbound of the hop (or, for TrAWG, a
	// userspace WireGuard endpoint); tag and detour are set by the engine.
	Outbound json.RawMessage `json:"outbound"`
	// Inner is the optional second hop dialled through Outbound: the SOCKS5
	// hop to a gateway logical exit (spec/bundle §4.2.3).
	Inner json.RawMessage `json:"inner,omitempty"`
}

// Load reads and validates a config file.
func Load(name string) (*File, error) {
	b, err := os.ReadFile(name) //nolint:gosec // operator-supplied config path
	if err != nil {
		return nil, err
	}
	var f File
	if err := json.Unmarshal(b, &f); err != nil {
		return nil, fmt.Errorf("pathconf: %s: %w", name, err)
	}
	if err := f.Validate(); err != nil {
		return nil, fmt.Errorf("pathconf: %s: %w", name, err)
	}
	return &f, nil
}

// Validate checks the invariants the agent relies on.
func (f *File) Validate() error {
	if f.Version != Version {
		return fmt.Errorf("unsupported version %d", f.Version)
	}
	if len(f.Paths) == 0 {
		return errors.New("no paths")
	}
	seen := map[path.PathID]bool{}
	for i, p := range f.Paths {
		switch {
		case p.ID == "":
			return fmt.Errorf("path %d: empty id", i)
		case seen[p.ID]:
			return fmt.Errorf("path %q: duplicate id", p.ID)
		case p.Entry == "":
			return fmt.Errorf("path %q: empty entry", p.ID)
		case p.Probe != "" && !validHostPort(p.Probe):
			return fmt.Errorf("path %q: probe must be host:port", p.ID)
		case p.PriorMS < 0:
			return fmt.Errorf("path %q: negative prior", p.ID)
		case !json.Valid(p.Outbound) || len(p.Outbound) == 0 || p.Outbound[0] != '{':
			return fmt.Errorf("path %q: outbound must be a JSON object", p.ID)
		case len(p.Inner) > 0 && (!json.Valid(p.Inner) || p.Inner[0] != '{'):
			return fmt.Errorf("path %q: inner must be a JSON object", p.ID)
		case len(p.Inner) > 0 && (p.Exit == "" || p.Exit == p.Entry):
			return fmt.Errorf("path %q: inner hop without an exit", p.ID)
		}
		if err := checkTransport(p.Transport, p.Outbound); err != nil {
			return fmt.Errorf("path %q: %w", p.ID, err)
		}
		seen[p.ID] = true
	}
	return nil
}

// hopShape is the part of a sing-box outbound that decides its transport.
type hopShape struct {
	Type      string `json:"type"`
	System    bool   `json:"system"`
	Flow      string `json:"flow"`
	Transport *struct {
		Type string `json:"type"`
		Mode string `json:"mode"`
		Path string `json:"path"`
	} `json:"transport"`
}

// checkTransport checks that the outbound of a path implements the
// transport profile the path claims, for the known profile ids (a profile
// id drives path choice, so a mismatch would mislead the kernel). Other ids
// are not checked.
func checkTransport(profile string, outbound json.RawMessage) error {
	var h hopShape
	if err := json.Unmarshal(outbound, &h); err != nil {
		return fmt.Errorf("outbound: %w", err)
	}
	switch profile {
	case TrRealityVision:
		if h.Type != "vless" || h.Flow != "xtls-rprx-vision" || h.Transport != nil {
			return fmt.Errorf("transport %s needs a vless outbound with flow xtls-rprx-vision and no v2ray transport", profile)
		}
	case TrXHTTPStream, TrXHTTPPacket:
		mode := strings.TrimPrefix(profile, "xhttp-")
		switch {
		case h.Type != "vless" || h.Flow != "":
			return fmt.Errorf("transport %s needs a vless outbound without flow", profile)
		case h.Transport == nil || h.Transport.Type != "xhttp" || h.Transport.Mode != mode:
			return fmt.Errorf("transport %s needs transport {type: xhttp, mode: %s}", profile, mode)
		case h.Transport.Path == "":
			return fmt.Errorf("transport %s needs an xhttp path", profile)
		}
	case TrHysteria2:
		if h.Type != "hysteria2" {
			return fmt.Errorf("transport %s needs a hysteria2 outbound", profile)
		}
	case TrAWG:
		if h.Type != "wireguard" || h.System {
			return fmt.Errorf("transport %s needs a userspace wireguard endpoint (system=false)", profile)
		}
	}
	return nil
}

// Candidates returns the kernel candidates in file order, with the failure
// domains of each path derived from its outbound (DomainOf).
func (f *File) Candidates() []path.Candidate {
	out := make([]path.Candidate, len(f.Paths))
	for i, p := range f.Paths {
		hops := []path.Hop{{Node: p.Entry, Transport: p.Transport}}
		if p.Exit != "" && p.Exit != p.Entry {
			hops = append(hops, path.Hop{Node: p.Exit})
		}
		out[i] = path.Candidate{
			Spec: path.PathSpec{
				ID:       p.ID,
				Hops:     hops,
				CarryUDP: p.UDP,
				Warm:     p.Warm,
				Domain:   DomainOf(p.Outbound),
			},
			Prior: time.Duration(p.PriorMS) * time.Millisecond,
		}
	}
	return out
}

// DomainOf derives the failure domains of a path (contract C10) from
// its sing-box outbound: the server address, the outer L4 protocol, the
// transport family (the V2Ray transport if any, else "reality" for a
// Reality handshake, else the outbound type) and the TLS server name.
// Fields it cannot find stay empty (unknown, never shared). A WireGuard
// endpoint's server is the address of its first peer.
func DomainOf(outbound json.RawMessage) path.Domain {
	var ob struct {
		Type   string `json:"type"`
		Server string `json:"server"`
		Peers  []struct {
			Address string `json:"address"`
		} `json:"peers"`
		TLS struct {
			ServerName string `json:"server_name"`
			Reality    struct {
				Enabled bool `json:"enabled"`
			} `json:"reality"`
		} `json:"tls"`
		Transport struct {
			Type string `json:"type"`
		} `json:"transport"`
	}
	if json.Unmarshal(outbound, &ob) != nil {
		return path.Domain{}
	}
	if ob.Server == "" && len(ob.Peers) > 0 {
		ob.Server = ob.Peers[0].Address
	}
	d := path.Domain{Endpoint: ob.Server, L4: path.NetTCP, Family: ob.Type, SNI: ob.TLS.ServerName}
	switch ob.Type {
	case "hysteria", "hysteria2", "tuic", "wireguard":
		d.L4 = path.NetUDP
	}
	switch {
	case ob.Transport.Type != "":
		d.Family = ob.Transport.Type
	case ob.TLS.Reality.Enabled:
		d.Family = "reality"
	}
	return d
}

// ProbeTargetOf returns the probe target of path id: its own Probe, or
// File.Probe.Target. It is an engine.Config.ProbeTargetFor.
func (f *File) ProbeTargetOf(id path.PathID) string {
	for _, p := range f.Paths {
		if p.ID == id && p.Probe != "" {
			return p.Probe
		}
	}
	return f.Probe.Target
}

func validHostPort(s string) bool {
	h, port, err := net.SplitHostPort(s)
	return err == nil && h != "" && port != "" && port != "0"
}

// Resolve is an engine.HopResolver over the file. A chain has one outbound
// too: the exit hop is taken by the entry, not by this device.
func (f *File) Resolve(spec path.PathSpec) ([]json.RawMessage, error) {
	for _, p := range f.Paths {
		if p.ID == spec.ID {
			if len(p.Inner) > 0 {
				return []json.RawMessage{p.Outbound, p.Inner}, nil
			}
			return []json.RawMessage{p.Outbound}, nil
		}
	}
	return nil, fmt.Errorf("pathconf: unknown path %q", spec.ID)
}

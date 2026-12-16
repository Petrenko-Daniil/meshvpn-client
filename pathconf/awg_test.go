package pathconf

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"meshvpn.local/core/bundle"
	"meshvpn.local/core/compile"
	"meshvpn.local/core/hlc"
	"meshvpn.local/core/path"
)

// TestCompileToPathconfAWG maps a core/compile AWG entry to a userspace
// WireGuard endpoint hop, or to a clear error without the AWG build tags.
func TestCompileToPathconfAWG(t *testing.T) {
	st, sec, devID, viewIn, nowSec := buildCompileFixture(t, false, nil)
	view, devCreds, err := compile.DeviceBundle(st, sec, devID, viewIn, nowSec)
	if err != nil {
		t.Fatalf("compile.DeviceBundle: %v", err)
	}
	if len(view.Entries) != 1 || view.Entries[0].Transport.Protocol != compile.ProtoAWG {
		t.Fatalf("unexpected view entries: %+v", view.Entries)
	}
	if len(devCreds.Creds) != 1 || len(devCreds.Creds[0].Secret) != 32 || len(devCreds.Creds[0].Addr4) != 4 || len(devCreds.Creds[0].Addr6) != 16 {
		t.Fatalf("unexpected awg cred: %+v", devCreds.Creds)
	}
	cred := devCreds.Creds[0]

	cfg, err := FromBundle(view, devCreds, hlc.New(nowSec*1000, 0).Uint64())
	if !awgSupported {
		if err == nil || !errors.Is(err, errAWGNotBuilt) || !strings.Contains(err.Error(), awgBuildTags) {
			t.Fatalf("FromBundle without AWG tags: err = %v, want %v", err, errAWGNotBuilt)
		}
		return
	}
	if err != nil {
		t.Fatalf("FromBundle: %v", err)
	}
	if len(cfg.Paths) != 1 {
		t.Fatalf("paths = %d, want 1", len(cfg.Paths))
	}
	p := cfg.Paths[0]
	// The fixture view issues the chain E→X (path-ex), so the AWG entry is
	// a two-hop path to X (issue #7).
	if p.ID != "e-awg@path-ex" || p.Exit == "" || p.Transport != TrAWG || !p.UDP {
		t.Fatalf("awg entry = %+v", p)
	}

	var ep struct {
		Type       string   `json:"type"`
		System     bool     `json:"system"`
		MTU        uint32   `json:"mtu"`
		Address    []string `json:"address"`
		PrivateKey string   `json:"private_key"`
		Jc, Jmin   uint64
		Jmax       uint64 `json:"jmax"`
		S1, S2     uint64
		H1, H2     uint64
		H3, H4     uint64
		Peers      []struct {
			Address    string   `json:"address"`
			Port       uint16   `json:"port"`
			PublicKey  string   `json:"public_key"`
			AllowedIPs []string `json:"allowed_ips"`
			Keepalive  int      `json:"persistent_keepalive_interval"`
		} `json:"peers"`
		DNS any `json:"dns"`
	}
	if err := json.Unmarshal(p.Outbound, &ep); err != nil {
		t.Fatal(err)
	}
	a4, _ := netip.AddrFromSlice(cred.Addr4)
	a6, _ := netip.AddrFromSlice(cred.Addr6)
	wantAddr := []string{netip.PrefixFrom(a4, 32).String(), netip.PrefixFrom(a6, 128).String()}
	switch {
	case ep.Type != "wireguard" || ep.System:
		t.Fatalf("endpoint type/system = %q/%v", ep.Type, ep.System)
	case ep.MTU != 1380:
		t.Fatalf("mtu = %d, want 1380", ep.MTU)
	case !slices.Equal(ep.Address, wantAddr):
		t.Fatalf("address = %v, want %v", ep.Address, wantAddr)
	case ep.PrivateKey != base64.StdEncoding.EncodeToString(cred.Secret):
		t.Fatal("private_key does not encode NodeCred.Secret")
	case ep.Jc != 4 || ep.Jmin != 40 || ep.Jmax != 70 || ep.S1 != 15 || ep.S2 != 30 ||
		ep.H1 != 11 || ep.H2 != 22 || ep.H3 != 33 || ep.H4 != 44:
		t.Fatalf("obfs params = %+v", ep)
	case ep.DNS != nil:
		t.Fatalf("dns must not reach the engine, got %v", ep.DNS)
	case len(ep.Peers) != 1:
		t.Fatalf("peers = %+v", ep.Peers)
	}
	peer := ep.Peers[0]
	if peer.Address != "192.0.2.10" || peer.Port != 51820 ||
		peer.PublicKey != base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x33}, 32)) ||
		!slices.Equal(peer.AllowedIPs, []string{"0.0.0.0/0", "::/0"}) || peer.Keepalive != awgKeepalive {
		t.Fatalf("peer = %+v", peer)
	}

	eps, err := cfg.Endpoints()
	if err != nil {
		t.Fatalf("Endpoints: %v", err)
	}
	if want := []Endpoint{{Addr: netip.MustParseAddr("192.0.2.10"), Port: 51820, Proto: "udp"}}; !slices.Equal(eps, want) {
		t.Fatalf("Endpoints = %v, want %v", eps, want)
	}
	d := cfg.Candidates()[0].Spec.Domain
	if d.Endpoint != "192.0.2.10" || d.L4 != path.NetUDP || d.Family != "wireguard" {
		t.Fatalf("domain = %+v", d)
	}
	hops, err := cfg.MarkedResolver(0x2a)(cfg.Candidates()[0].Spec)
	if err != nil || !bytes.Contains(hops[0], []byte(`"routing_mark":42`)) {
		t.Fatalf("MarkedResolver = %s, %v", hops, err)
	}
}

func TestAWGEntryRejectsInvalidInput(t *testing.T) {
	if !awgSupported {
		t.Skip("client built without AWG tags")
	}
	key := bytes.Repeat([]byte{0x66}, 32)
	obfs := func(over map[string]bundle.Scalar) map[string]bundle.Scalar {
		m := map[string]bundle.Scalar{
			"pbk": bundle.Bytes(key), "mtu": bundle.Uint(1420),
			"jc": bundle.Uint(4), "jmin": bundle.Uint(40), "jmax": bundle.Uint(70),
			"s1": bundle.Uint(15), "s2": bundle.Uint(30),
			"h1": bundle.Uint(11), "h2": bundle.Uint(22), "h3": bundle.Uint(33), "h4": bundle.Uint(44),
		}
		for k, v := range over {
			m[k] = v
		}
		return m
	}
	good := bundle.NodeCred{Secret: key, Addr4: []byte{10, 0, 0, 2}}
	cases := []struct {
		name    string
		params  map[string]bundle.Scalar
		cred    bundle.NodeCred
		wantErr string
	}{
		{"short pbk", obfs(map[string]bundle.Scalar{"pbk": bundle.Bytes(key[:31])}), good, "pbk"},
		{"pbk as text", obfs(map[string]bundle.Scalar{"pbk": bundle.Text("x")}), good, "pbk"},
		{"mtu low", obfs(map[string]bundle.Scalar{"mtu": bundle.Uint(1279)}), good, "mtu"},
		{"mtu high", obfs(map[string]bundle.Scalar{"mtu": bundle.Uint(1501)}), good, "mtu"},
		{"bad dns", obfs(map[string]bundle.Scalar{"dns": bundle.Text("192.0.2.53, resolver")}), good, "dns"},
		{"jc too big", obfs(map[string]bundle.Scalar{"jc": bundle.Uint(129)}), good, "jc"},
		{"jmin > jmax", obfs(map[string]bundle.Scalar{"jmin": bundle.Uint(80)}), good, "jmin"},
		{"s1+56 == s2", obfs(map[string]bundle.Scalar{"s2": bundle.Uint(71)}), good, "s1"},
		{"h duplicate", obfs(map[string]bundle.Scalar{"h4": bundle.Uint(11)}), good, "distinct"},
		{"h too small", obfs(map[string]bundle.Scalar{"h1": bundle.Uint(4)}), good, "h1"},
		{"partial obfs", map[string]bundle.Scalar{"pbk": bundle.Bytes(key), "jc": bundle.Uint(4)}, good, "all of"},
		{"short secret", obfs(nil), bundle.NodeCred{Secret: key[:16], Addr4: []byte{10, 0, 0, 2}}, "secret"},
		{"no address", obfs(nil), bundle.NodeCred{Secret: key}, "address"},
		{"bad addr6", obfs(nil), bundle.NodeCred{Secret: key, Addr6: []byte{1, 2, 3, 4}}, "Addr6"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, _, _, err := awgEndpoint("192.0.2.10", 51820, tc.cred, tc.params)
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("err = %v, want it to mention %q", err, tc.wantErr)
			}
		})
	}

	// Plain WireGuard framing: no obfuscation keys, default MTU.
	ob, tr, udp, err := awgEndpoint("2001:db8::10", 51820, bundle.NodeCred{Secret: key, Addr6: netip.MustParseAddr("2001:db8::2").AsSlice()}, map[string]bundle.Scalar{"pbk": bundle.Bytes(key)})
	if err != nil || tr != TrAWG || !udp {
		t.Fatalf("plain wireguard: %v %q %v", err, tr, udp)
	}
	if ob["mtu"] != uint64(awgDefaultMTU) {
		t.Fatalf("default mtu = %v", ob["mtu"])
	}
	if _, has := ob["jc"]; has {
		t.Fatal("plain wireguard must not set obfuscation keys")
	}
}

func TestCheckTransportAWG(t *testing.T) {
	if err := checkTransport(TrAWG, json.RawMessage(`{"type":"wireguard","system":false}`)); err != nil {
		t.Fatal(err)
	}
	for _, raw := range []string{`{"type":"wireguard","system":true}`, `{"type":"vless"}`} {
		if err := checkTransport(TrAWG, json.RawMessage(raw)); err == nil {
			t.Fatalf("checkTransport(awg, %s) = nil, want error", raw)
		}
	}
}

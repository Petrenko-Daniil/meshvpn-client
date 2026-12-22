//go:build with_wireguard && with_gvisor

package engine_test

// End-to-end two-hop chains (issue #7): client engine + path kernel →
// entry meshbox → (AWG overlay, SOCKS5 inner hop) → exit meshbox → target.
//
// The entry and exit boxes mirror what server/engine (meshd) configures for
// a chain: the entry routes its client inbound to a SOCKS5 outbound whose
// detour is the overlay endpoint, the exit accepts that hop on a loopback
// gateway inbound and serves the probe sink on its overlay address. The
// entry's public inbound is plain SOCKS5 here: the public transport is not
// what this test is about (server/engine tests run the chain behind
// Hysteria2).
//
// The overlay needs the WireGuard endpoint and gVisor, so this file builds
// only with `-tags with_utls,with_quic,with_xhttp,with_wireguard,with_gvisor`.

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"testing"
	"time"

	"meshvpn.local/client/agent"
	"meshvpn.local/client/engine"
	"meshvpn.local/core/path"
	"meshvpn.local/engine/meshbox"
)

const (
	e2eOverlayTag = "__overlay_mvo0"
	e2eGatewayTag = "__gateway"
	e2eGatewayOv  = 1080 // overlay-only gateway port (server/engine.OverlayGatewayPort)
	e2eSinkPort   = 8080
)

type wgKey struct{ priv, pub string }

func newWGKey(t *testing.T) wgKey {
	t.Helper()
	k, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return wgKey{base64.StdEncoding.EncodeToString(k.Bytes()), base64.StdEncoding.EncodeToString(k.PublicKey().Bytes())}
}

func e2eFreePort(t *testing.T, network string) uint16 {
	t.Helper()
	if network == "udp" {
		pc, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = pc.Close() }()
		return uint16(pc.LocalAddr().(*net.UDPAddr).Port) //nolint:gosec // port
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	return uint16(ln.Addr().(*net.TCPAddr).Port) //nolint:gosec // port
}

func newServer(t *testing.T, cfg map[string]any) *meshbox.Server {
	t.Helper()
	raw, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	srv, err := meshbox.NewServer(meshbox.ServerConfig{RawConfig: raw})
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Close() })
	return srv
}

func upsertOverlay(t *testing.T, srv *meshbox.Server, self netip.Prefix, key wgKey, port uint16, peer meshbox.AWGPeer) {
	t.Helper()
	bare := peer
	bare.Endpoint = ""
	if err := srv.UpsertInbound(meshbox.AWGInbound{
		Tag: e2eOverlayTag, Name: "mvo0", Addresses: []netip.Prefix{self}, PrivateKey: key.priv,
		ListenPort: port, MTU: 1420, Peers: []meshbox.AWGPeer{bare},
	}); err != nil {
		t.Fatal(err)
	}
	// UpsertInbound drops the endpoint port (meshbox); ReplaceAWGPeers does not.
	if err := srv.ReplaceAWGPeers(e2eOverlayTag, []meshbox.AWGPeer{peer}); err != nil {
		t.Fatal(err)
	}
}

// e2eChain is one entry→exit pair on its own overlay network 100.64.n.0/24.
type e2eChain struct {
	entrySocks uint16
	exitOv     netip.Addr
	exit       *meshbox.Server
	// blackhole removes the exit's overlay endpoint (the entry stays up);
	// restore puts it back.
	blackhole, restore func()
}

func startE2EChain(t *testing.T, n int, sink string) e2eChain {
	t.Helper()
	entryOv := netip.MustParsePrefix(fmt.Sprintf("100.64.%d.1/24", n))
	exitOv := netip.MustParsePrefix(fmt.Sprintf("100.64.%d.2/24", n))
	ek, xk := newWGKey(t), newWGKey(t)
	ewg, xwg := e2eFreePort(t, "udp"), e2eFreePort(t, "udp")
	sinkAP := netip.MustParseAddrPort(sink)

	gw := e2eFreePort(t, "tcp")
	lo := loopbackDefaultInterface()
	exitRoute := map[string]any{"final": "direct", "rules": []any{
		map[string]any{"ip_cidr": []string{netip.PrefixFrom(exitOv.Addr(), 32).String(), "127.0.0.1/32"}, "port": []int{e2eSinkPort},
			"action": "route", "outbound": "direct", "override_address": sinkAP.Addr().String(), "override_port": sinkAP.Port()},
		map[string]any{"inbound": []string{e2eOverlayTag}, "port": []int{e2eGatewayOv},
			"action": "route", "outbound": "direct", "override_address": "127.0.0.1", "override_port": gw},
		map[string]any{"inbound": []string{e2eOverlayTag}, "action": "reject"},
	}}
	if lo != "" {
		exitRoute["default_interface"] = lo
	}
	exit := newServer(t, map[string]any{
		"log":       map[string]any{"level": "error"},
		"inbounds":  []any{map[string]any{"type": "socks", "tag": e2eGatewayTag, "listen": "127.0.0.1", "listen_port": gw}},
		"outbounds": []any{map[string]any{"type": "direct", "tag": "direct"}},
		"route":     exitRoute,
	})
	exitPeer := meshbox.AWGPeer{
		UserKey: "peer:entry", PublicKey: ek.pub, AllowedIPs: []netip.Prefix{netip.PrefixFrom(entryOv.Addr(), 32)},
		Endpoint: fmt.Sprintf("127.0.0.1:%d", ewg),
	}
	upsertOverlay(t, exit, exitOv, xk, xwg, exitPeer)

	placeholder := newWGKey(t)
	entryRoute := map[string]any{"final": "direct", "rules": []any{
		map[string]any{"inbound": []string{"in"}, "action": "route", "outbound": "via-exit"},
	}}
	if lo != "" {
		entryRoute["default_interface"] = lo
	}
	entry := newServer(t, map[string]any{
		"log": map[string]any{"level": "error"},
		"endpoints": []any{map[string]any{
			"type": "wireguard", "tag": e2eOverlayTag, "system": false,
			"address": []string{entryOv.String()}, "private_key": placeholder.priv, "peers": []any{},
		}},
		"outbounds": []any{
			map[string]any{"type": "direct", "tag": "direct"},
			map[string]any{"type": "socks", "tag": "via-exit", "version": "5", "server": exitOv.Addr().String(),
				"server_port": e2eGatewayOv, "detour": e2eOverlayTag,
				"udp_over_tcp": map[string]any{"enabled": true, "version": 2}},
		},
		"route": entryRoute,
	})
	rm, ok := entry.Box().Endpoint().(interface{ Remove(string) error })
	if !ok {
		t.Fatal("endpoint manager cannot remove")
	}
	if err := rm.Remove(e2eOverlayTag); err != nil {
		t.Fatal(err)
	}
	upsertOverlay(t, entry, entryOv, ek, ewg, meshbox.AWGPeer{
		UserKey: "peer:exit", PublicKey: xk.pub, AllowedIPs: []netip.Prefix{netip.PrefixFrom(exitOv.Addr(), 32)},
		Endpoint: fmt.Sprintf("127.0.0.1:%d", xwg), PersistentKeepalive: "2",
	})
	socks := e2eFreePort(t, "tcp")
	raw, _ := json.Marshal(map[string]any{"type": "socks", "tag": "in", "listen": "127.0.0.1", "listen_port": socks})
	if err := entry.UpsertInbound(meshbox.RawInboundSpec{Tag: "in", Type: "socks", Raw: raw}); err != nil {
		t.Fatal(err)
	}
	return e2eChain{
		entrySocks: socks, exitOv: exitOv.Addr(), exit: exit,
		blackhole: func() {
			if err := exit.RemoveInbound(e2eOverlayTag); err != nil {
				t.Error(err)
			}
		},
		restore: func() { upsertOverlay(t, exit, exitOv, xk, xwg, exitPeer) },
	}
}

func pathInfo(a *agent.Agent, id path.PathID) path.Info {
	for _, in := range a.Snapshot().Paths {
		if in.Path == id {
			return in
		}
	}
	return path.Info{}
}

// TestChainSelectionAndExitFailover: the kernel prefers the verified chain
// with the lower cost, then fails over to the other chain when the first
// chain's exit is blackholed while its entry stays up.
func TestChainSelectionAndExitFailover(t *testing.T) {
	if testing.Short() {
		t.Skip("slow: waits for path recovery (~30 s)")
	}
	echo := echoServer(t)
	sink := probeServer(t).Listener.Addr().String()
	c1, c2 := startE2EChain(t, 1, sink), startE2EChain(t, 2, sink)

	chains := map[path.PathID]e2eChain{"c1": c1, "c2": c2}
	cands := []path.Candidate{
		{Spec: path.PathSpec{ID: "c1", Hops: []path.Hop{{Node: "e1", Transport: "socks"}, {Node: "x1"}},
			Domain: path.Domain{Endpoint: "e1", L4: path.NetTCP}}, Prior: 30 * time.Millisecond},
		{Spec: path.PathSpec{ID: "c2", Hops: []path.Hop{{Node: "e2", Transport: "socks"}, {Node: "x2"}},
			Domain: path.Domain{Endpoint: "e2", L4: path.NetTCP}}, Prior: 120 * time.Millisecond},
	}
	kc := path.DefaultConfig()
	kc.TickInterval = 20 * time.Millisecond
	a := agent.New(agent.Config{Kernel: &kc, TickInterval: kc.TickInterval}, cands)
	engCfg := engine.Config{
		Decider: a.Decider(),
		Resolver: func(s path.PathSpec) ([]json.RawMessage, error) {
			c, ok := chains[s.ID]
			if !ok {
				return nil, fmt.Errorf("unknown path %q", s.ID)
			}
			// One outbound: the client dials only the entry.
			return []json.RawMessage{json.RawMessage(fmt.Sprintf(
				`{"type":"socks","server":"127.0.0.1","server_port":%d,"version":"5"}`, c.entrySocks))}, nil
		},
		ProbeTargetFor: func(id path.PathID) string {
			return net.JoinHostPort(chains[id].exitOv.String(), fmt.Sprint(e2eSinkPort))
		},
		DialTimeout:    2 * time.Second,
		SampleInterval: 50 * time.Millisecond,
		LogLevel:       "error",
	}
	engine.SetDefaultInterfaceForTest(&engCfg, loopbackDefaultInterface())
	eng, err := engine.New(engCfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := eng.Start(); err != nil {
		t.Fatal(err)
	}
	if err := a.Start(eng); err != nil {
		_ = eng.Shutdown()
		t.Fatal(err)
	}
	t.Cleanup(func() {
		a.Stop()
		_ = eng.Shutdown()
	})

	// Phase 1: exit 2 is blackholed from the start. Only c1 verifies, and
	// new connections take it although both entries answer.
	c2.blackhole()
	waitFor(t, 20*time.Second, "c1 verified", func() bool {
		i := pathInfo(a, "c1")
		return i.Verified && i.State == path.Healthy
	})
	if i := pathInfo(a, "c2"); i.Verified && i.State == path.Healthy {
		t.Fatalf("c2 healthy with its exit blackholed: %+v", i)
	}
	for range 3 {
		dialOn(t, a, eng.ProxyAddr(), echo, "c1")
	}

	// Phase 2: exit 2 comes back and c2 verifies; then exit 1 is
	// blackholed while entry 1 stays up. Connections fail over to c2.
	c2.restore()
	waitFor(t, 30*time.Second, "c2 verified", func() bool {
		i := pathInfo(a, "c2")
		return i.Verified && i.State == path.Healthy
	})
	c1.blackhole()
	deadline := time.Now().Add(30 * time.Second)
	for !tryOn(a, eng.ProxyAddr(), echo, "c2") {
		if time.Now().After(deadline) {
			t.Fatalf("no failover to c2: c1=%+v c2=%+v", pathInfo(a, "c1"), pathInfo(a, "c2"))
		}
		time.Sleep(200 * time.Millisecond)
	}
	waitFor(t, 15*time.Second, "c1 marked down", func() bool {
		s := pathInfo(a, "c1").State
		return s == path.Failed || s == path.Suspect
	})
}

// tryOn opens one echo connection through the engine and reports whether
// it works and is carried by path want.
func tryOn(a *agent.Agent, proxy, echo string, want path.PathID) bool {
	c, err := socks5Dial(proxy, echo)
	if err != nil {
		return false
	}
	defer func() { _ = c.Close() }()
	if roundTrip(c) != nil {
		return false
	}
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if pathInfo(a, want).Conns > 0 {
			return true
		}
		time.Sleep(20 * time.Millisecond)
	}
	return false
}

func dialOn(t *testing.T, a *agent.Agent, proxy, echo string, want path.PathID) {
	t.Helper()
	if !tryOn(a, proxy, echo, want) {
		t.Fatalf("connection not carried by %s: c1=%+v c2=%+v", want, pathInfo(a, "c1"), pathInfo(a, "c2"))
	}
}

func waitFor(t *testing.T, d time.Duration, what string, ok func() bool) {
	t.Helper()
	deadline := time.Now().Add(d)
	for !ok() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

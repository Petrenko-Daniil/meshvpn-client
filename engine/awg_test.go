//go:build with_wireguard && with_awg && with_gvisor

package engine_test

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"meshvpn.local/client/engine"
	"meshvpn.local/client/pathconf"
	"meshvpn.local/core/bundle"
	"meshvpn.local/core/compile"
	"meshvpn.local/core/creds"
	"meshvpn.local/core/hlc"
	"meshvpn.local/core/path"
	"meshvpn.local/engine/meshbox"
)

func genX25519(t *testing.T) (pub []byte, privB64 string) {
	t.Helper()
	k, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k.PublicKey().Bytes(), base64.StdEncoding.EncodeToString(k.Bytes())
}

func startAWGProbeHTTPServer(t *testing.T, onHello func()) string {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/hello", func(w http.ResponseWriter, _ *http.Request) {
		onHello()
		_, _ = io.WriteString(w, "hello-over-awg")
	})
	mux.HandleFunc("/generate_204", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("/bytes/", func(w http.ResponseWriter, r *http.Request) {
		n, err := strconv.Atoi(strings.TrimPrefix(r.URL.Path, "/bytes/"))
		if err != nil || n < 0 || n > 1<<20 {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Content-Length", strconv.Itoa(n))
		_, _ = w.Write(bytes.Repeat([]byte{'a'}, n))
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	_, port, err := net.SplitHostPort(srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	return port
}

// compileAWG compiles a one-entry AWG device bundle with core/compile for
// an entry at 127.0.0.1:port whose AWG server key is srvPub, and maps it
// with pathconf. It returns the file plus the device's tunnel IPv4 and
// base64 public key (derived from NodeCred.Secret) for the server peer.
func compileAWG(t *testing.T, port uint16, srvPub []byte, obfs map[string]bundle.Scalar) (*pathconf.File, netip.Addr, string) {
	t.Helper()
	const nowSec int64 = 1_765_000_600
	netID := bytes.Repeat([]byte{0x91}, 32)
	master := bytes.Repeat([]byte{0x42}, 32)
	nodeE := bytes.Repeat([]byte{0xe1}, 32)
	nodeX := bytes.Repeat([]byte{0xe2}, 32)
	userID := bytes.Repeat([]byte{0xa1}, 16)
	devID := []byte("dev-awg-loopback")
	bucket := []byte("default")
	pool4 := netip.MustParsePrefix("10.77.0.0/16")
	pool6 := netip.MustParsePrefix("fd6d:6573:6876::/64")

	pseudoSec, err := creds.PseudoSecret(master, netID)
	if err != nil {
		t.Fatal(err)
	}
	credSec, err := creds.CredSecret(master, netID, 0)
	if err != nil {
		t.Fatal(err)
	}
	uidE, err := creds.UID(pseudoSec, nodeE, userID)
	if err != nil {
		t.Fatal(err)
	}
	pool, err := creds.NewPool(pool4, pool6)
	if err != nil {
		t.Fatal(err)
	}
	alloc, err := pool.Allocate(nil, uidE, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	st := &compile.State{
		NetworkID:     netID,
		OverlayPrefix: netip.MustParsePrefix("100.64.0.0/10"),
		Nodes: []compile.Node{
			{
				ID:      nodeE,
				Roles:   []string{compile.RoleEntry},
				Overlay: netip.MustParseAddr("100.64.0.1"),
				Endpoints: []compile.Endpoint{
					{Ref: []byte("e-awg"), Address: netip.MustParseAddr("127.0.0.1"), Port: port, Profile: []byte("p-awg"), Bucket: bucket},
				},
				AWG: &compile.AWGPub{PublicKey: srvPub, Pool4: pool4, Pool6: pool6, Obfs: obfs},
			},
			{ID: nodeX, Roles: []string{compile.RoleExit}, Overlay: netip.MustParseAddr("100.64.0.2")},
		},
		Profiles: []compile.Profile{{
			ID:       []byte("p-awg"),
			Protocol: compile.ProtoAWG,
			Params:   map[string]bundle.Scalar{compile.ParamMTU: bundle.Uint(1380)},
		}},
		Users:   []compile.User{{ID: userID, Status: compile.UserActive}},
		Devices: []compile.Device{{ID: devID, User: userID}},
		Leases: []compile.Lease{{
			ID:     bytes.Repeat([]byte{0x55}, 32),
			Node:   nodeE,
			UID:    uidE,
			IPv4:   alloc.IPv4,
			HLC:    hlc.New((nowSec-100)*1000, 0).Uint64(),
			Author: bytes.Repeat([]byte{0x66}, 32),
			OpHash: bytes.Repeat([]byte{0x77}, 32),
		}},
	}
	viewIn := compile.ViewInput{
		Variant:     bundle.VariantLogical,
		Bucket:      bucket,
		Paths:       []bundle.ModelPath{{ID: []byte("path-ex"), Entry: nodeE, Exit: nodeX, Hops: [][]byte{nodeX}}},
		ExitClasses: []bundle.ExitClass{{Name: "generic", Exits: [][]byte{nodeX}}},
		Tactics:     bundle.Tactics{Switching: bundle.Switching{MaxHops: 3}},
	}
	sec := compile.IssuerSecrets{PseudoSecret: pseudoSec, CredSecrets: map[uint64][]byte{0: credSec}}
	view, devCreds, err := compile.DeviceBundle(st, sec, devID, viewIn, nowSec)
	if err != nil {
		t.Fatalf("compile.DeviceBundle: %v", err)
	}
	if len(devCreds.Creds) != 1 {
		t.Fatalf("creds = %+v, want one AWG cred", devCreds.Creds)
	}
	cred := devCreds.Creds[0]
	priv, err := ecdh.X25519().NewPrivateKey(cred.Secret)
	if err != nil {
		t.Fatalf("AWG secret is not an X25519 key: %v", err)
	}
	addr4, ok := netip.AddrFromSlice(cred.Addr4)
	if !ok {
		t.Fatalf("AWG cred without Addr4: %+v", cred)
	}
	cfg, err := pathconf.FromBundle(view, devCreds, hlc.New(nowSec*1000, 0).Uint64())
	if err != nil {
		t.Fatalf("pathconf.FromBundle: %v", err)
	}
	if len(cfg.Paths) != 1 || cfg.Paths[0].Transport != pathconf.TrAWG {
		t.Fatalf("pathconf paths = %+v, want one awg path", cfg.Paths)
	}
	return cfg, addr4, base64.StdEncoding.EncodeToString(priv.PublicKey().Bytes())
}

// TestEngineAWGLoopbackHTTPAndProbe runs core/compile -> pathconf -> engine
// against an in-process meshbox AWG inbound on loopback: an HTTP fetch and
// light/deep probes go through the AWG endpoint hop (userspace netstack).
func TestEngineAWGLoopbackHTTPAndProbe(t *testing.T) {
	srvPub, srvPriv := genX25519(t)

	lo := loopbackDefaultInterface()
	srvRoute := map[string]any{"final": "direct"}
	if lo != "" {
		srvRoute["default_interface"] = lo
	}
	srvRaw, err := json.Marshal(map[string]any{
		"log":       map[string]any{"level": "error"},
		"outbounds": []any{map[string]any{"type": "direct", "tag": "direct"}},
		"route":     srvRoute,
	})
	if err != nil {
		t.Fatal(err)
	}
	srv, err := meshbox.NewServer(meshbox.ServerConfig{RawConfig: srvRaw})
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Close() })
	if err := srv.UpsertInbound(meshbox.AWGInbound{
		Tag:        "awg-in",
		Addresses:  []netip.Prefix{netip.MustParsePrefix("10.77.0.1/16")},
		PrivateKey: srvPriv,
		MTU:        1380,
		AWG: &meshbox.AWGOptions{
			Jc: 4, Jmin: 40, Jmax: 70, S1: 15, S2: 30,
			H1: "11", H2: "22", H3: "33", H4: "44",
		},
	}); err != nil {
		t.Fatalf("UpsertInbound AWG: %v", err)
	}
	awgPort, err := srv.InboundPort("awg-in")
	if err != nil {
		t.Fatal(err)
	}

	cfg, addr4, cliPub := compileAWG(t, awgPort, srvPub, map[string]bundle.Scalar{
		"Jc": bundle.Uint(4), "Jmin": bundle.Uint(40), "Jmax": bundle.Uint(70),
		"S1": bundle.Uint(15), "S2": bundle.Uint(30),
		"H1": bundle.Uint(11), "H2": bundle.Uint(22), "H3": bundle.Uint(33), "H4": bundle.Uint(44),
	})
	const userKey = "uid_1:0"
	if err := srv.AddAWGPeer("awg-in", meshbox.AWGPeer{
		UserKey:    userKey,
		PublicKey:  cliPub,
		AllowedIPs: []netip.Prefix{netip.PrefixFrom(addr4, 32)},
	}); err != nil {
		t.Fatalf("AddAWGPeer: %v", err)
	}

	// The server session of a plain proxied GET is short-lived: without
	// "Proxy-Connection: keep-alive" the engine's HTTP inbound closes the
	// upstream connection right after the response. Snapshot the sessions
	// while the request is in flight, when the session must exist.
	inFlight := make(chan map[string][]meshbox.SessionInfo, 1)
	httpPort := startAWGProbeHTTPServer(t, func() { inFlight <- srv.Sessions() })

	// The server endpoint maps its own tunnel address to loopback, so the
	// HTTP server is reachable inside the tunnel at 10.77.0.1.
	target := net.JoinHostPort("10.77.0.1", httpPort)
	spec := cfg.Candidates()[0].Spec
	engCfg := engine.Config{
		Decider:        &switchDecider{d: path.Decision{Path: spec.ID, Reason: path.ReasonPrimary}},
		Resolver:       cfg.MarkedResolver(0),
		ProbeTarget:    target,
		ProbeLightPath: "/generate_204",
		ProbeDeepPath:  "/bytes/%d",
		DialTimeout:    5 * time.Second,
		SampleInterval: 50 * time.Millisecond,
		LogLevel:       "error",
	}
	engine.SetDefaultInterfaceForTest(&engCfg, lo)
	eng, err := engine.New(engCfg)
	if err != nil {
		t.Fatalf("engine.New: %v", err)
	}
	var (
		evMu sync.Mutex
		evs  []path.Event
	)
	done := make(chan struct{})
	go func() {
		defer close(done)
		for ev := range eng.Events() {
			evMu.Lock()
			evs = append(evs, ev)
			evMu.Unlock()
		}
	}()
	t.Cleanup(func() {
		_ = eng.Shutdown()
		<-done
	})
	if err := eng.EnsurePaths(context.Background(), []path.PathSpec{spec}); err != nil {
		t.Fatalf("EnsurePaths: %v", err)
	}
	if err := eng.Start(); err != nil {
		t.Fatalf("engine.Start: %v", err)
	}

	proxyURL, err := url.Parse("http://" + eng.ProxyAddr())
	if err != nil {
		t.Fatal(err)
	}
	httpCli := &http.Client{
		Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)},
		Timeout:   5 * time.Second,
	}
	resp, err := httpCli.Get("http://" + target + "/hello")
	if err != nil {
		t.Fatalf("HTTP GET over AWG: %v", err)
	}
	body, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if err != nil {
		t.Fatalf("read HTTP body: %v", err)
	}
	if resp.StatusCode != http.StatusOK || string(body) != "hello-over-awg" {
		t.Fatalf("HTTP response = %d %q, want 200 hello-over-awg", resp.StatusCode, string(body))
	}
	// The handler sent the snapshot before it wrote the response.
	if sessions := <-inFlight; len(sessions[userKey]) == 0 {
		t.Fatalf("expected a server session for %s, got %+v", userKey, sessions)
	}

	for _, kind := range []path.ProbeKind{path.ProbeLight, path.ProbeDeep} {
		pid, err := eng.Probe(context.Background(), spec.ID, path.ProbeSpec{
			Kind:         kind,
			Timeout:      5 * time.Second,
			NewHandshake: true,
		})
		if err != nil {
			t.Fatalf("Probe(%d): %v", kind, err)
		}
		var pr *path.ProbeResult
		for deadline := time.Now().Add(5 * time.Second); pr == nil && time.Now().Before(deadline); {
			evMu.Lock()
			for _, ev := range evs {
				if ev.ProbeResult != nil && ev.ProbeResult.Probe == pid {
					pr = ev.ProbeResult
				}
			}
			evMu.Unlock()
			if pr == nil {
				time.Sleep(10 * time.Millisecond)
			}
		}
		if pr == nil || !pr.OK {
			t.Fatalf("Probe(%d) result = %+v, want OK", kind, pr)
		}
	}
}

// TestEngineAWGPathRemovedBeforeStart drops an AWG path that never ran a
// lifecycle stage; its endpoint must be closed directly (no leak, no panic).
func TestEngineAWGPathRemovedBeforeStart(t *testing.T) {
	srvPub, _ := genX25519(t)
	cfg, _, _ := compileAWG(t, 51820, srvPub, nil)
	eng, err := engine.New(engine.Config{
		Decider:  &switchDecider{d: path.Decision{Path: cfg.Paths[0].ID}},
		Resolver: cfg.MarkedResolver(0),
		LogLevel: "error",
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = eng.Shutdown() })
	if err := eng.EnsurePaths(context.Background(), []path.PathSpec{cfg.Candidates()[0].Spec}); err != nil {
		t.Fatalf("EnsurePaths: %v", err)
	}
	if err := eng.EnsurePaths(context.Background(), nil); err != nil {
		t.Fatalf("EnsurePaths(nil): %v", err)
	}
}

func TestEngineRejectsSystemWireGuardHop(t *testing.T) {
	srvPub, cliPriv := genX25519(t)
	hopJSON, err := json.Marshal(map[string]any{
		"type":        "wireguard",
		"system":      true,
		"address":     []string{"10.99.0.2/32"},
		"private_key": cliPriv,
		"peers": []any{map[string]any{
			"address":     "192.0.2.10",
			"port":        51820,
			"public_key":  base64.StdEncoding.EncodeToString(srvPub),
			"allowed_ips": []string{"0.0.0.0/0"},
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	eng, err := engine.New(engine.Config{
		Decider: &switchDecider{d: path.Decision{Path: "p1"}},
		Resolver: func(path.PathSpec) ([]json.RawMessage, error) {
			return []json.RawMessage{hopJSON}, nil
		},
		LogLevel: "error",
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = eng.Shutdown() })
	err = eng.EnsurePaths(context.Background(), []path.PathSpec{{ID: "p1", Hops: []path.Hop{{Node: "n1", Transport: "awg"}}}})
	if err == nil || !strings.Contains(err.Error(), "userspace") {
		t.Fatalf("EnsurePaths(system=true) = %v, want userspace error", err)
	}
}

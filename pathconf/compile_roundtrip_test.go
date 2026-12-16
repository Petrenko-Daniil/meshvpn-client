package pathconf

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"meshvpn.local/core/bundle"
	"meshvpn.local/core/compile"
	"meshvpn.local/core/creds"
	"meshvpn.local/core/hlc"
)

func buildCompileFixture(t *testing.T, includeNonAWG bool, hy2PublicKey []byte) (*compile.State, compile.IssuerSecrets, []byte, compile.ViewInput, int64) {
	t.Helper()
	const nowSec int64 = 1_765_000_600
	netID := bytes.Repeat([]byte{0x91}, 32)
	master := bytes.Repeat([]byte{0x42}, 32)
	nodeE := bytes.Repeat([]byte{0xe1}, 32)
	nodeX := bytes.Repeat([]byte{0xe2}, 32)
	userID := bytes.Repeat([]byte{0xa1}, 16)
	devID := []byte("dev-roundtrip-1")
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
	sec := compile.IssuerSecrets{
		PseudoSecret: pseudoSec,
		SecretGen:    0,
		CredSecrets:  map[uint64][]byte{0: credSec},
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

	entryAddr := netip.MustParseAddr("192.0.2.10")
	exitAddr := netip.MustParseAddr("198.51.100.20")
	endpoints := []compile.Endpoint{
		{Ref: []byte("e-awg"), Address: entryAddr, Port: 51820, Profile: []byte("p-awg"), Bucket: bucket},
	}
	if includeNonAWG {
		endpoints = append(endpoints,
			compile.Endpoint{Ref: []byte("e-hy2"), Address: entryAddr, Port: 8443, Profile: []byte("p-hy2"), Bucket: bucket},
			compile.Endpoint{Ref: []byte("e-vision"), Address: entryAddr, Port: 443, Profile: []byte("p-vision"), Bucket: bucket},
			compile.Endpoint{Ref: []byte("e-xhttp-packet"), Address: entryAddr, Port: 2053, Profile: []byte("p-xhttp-packet"), Bucket: bucket},
			compile.Endpoint{Ref: []byte("e-xhttp-stream"), Address: entryAddr, Port: 2083, Profile: []byte("p-xhttp-stream"), Bucket: bucket},
		)
	}

	st := &compile.State{
		NetworkID:     netID,
		OverlayPrefix: netip.MustParsePrefix("100.64.0.0/10"),
		Nodes: []compile.Node{
			{
				ID:        nodeE,
				Roles:     []string{compile.RoleEntry},
				Overlay:   netip.MustParseAddr("100.64.0.1"),
				Endpoints: endpoints,
				Region:    "EU",
				Reality: &compile.RealityPub{
					PublicKey: bytes.Repeat([]byte{0x11}, 32),
					ShortIDs:  [][]byte{{0xab, 0xcd}},
				},
				Hysteria2: &compile.Hysteria2Pub{
					CertSHA256: bytes.Repeat([]byte{0x22}, 32),
					PublicKey:  hy2PublicKey,
				},
				AWG: &compile.AWGPub{
					PublicKey: bytes.Repeat([]byte{0x33}, 32),
					Pool4:     pool4,
					Pool6:     pool6,
					Obfs: map[string]bundle.Scalar{
						"Jc": bundle.Uint(4), "Jmin": bundle.Uint(40), "Jmax": bundle.Uint(70),
						"S1": bundle.Uint(15), "S2": bundle.Uint(30),
						"H1": bundle.Uint(11), "H2": bundle.Uint(22), "H3": bundle.Uint(33), "H4": bundle.Uint(44),
					},
				},
			},
			{
				ID:      nodeX,
				Roles:   []string{compile.RoleExit},
				Overlay: netip.MustParseAddr("100.64.0.2"),
				Region:  "NL",
			},
		},
		Profiles: []compile.Profile{
			{
				ID:       []byte("p-awg"),
				Protocol: compile.ProtoAWG,
				Params: map[string]bundle.Scalar{
					compile.ParamMTU: bundle.Uint(1380),
					compile.ParamDNS: bundle.Text("192.0.2.53"),
				},
			},
			{
				ID:       []byte("p-hy2"),
				Protocol: compile.ProtoHysteria2,
				Params: map[string]bundle.Scalar{
					compile.ParamSNI: bundle.Text("hy2.example.org"),
				},
			},
			{
				ID:       []byte("p-vision"),
				Protocol: compile.ProtoVLESS,
				Params: map[string]bundle.Scalar{
					compile.ParamSecurity: bundle.Text("reality"),
					compile.ParamSNI:      bundle.Text("vision.example.com"),
					compile.ParamFlow:     bundle.Text("xtls-rprx-vision"),
					compile.ParamFP:       bundle.Text("firefox"),
					compile.ParamDest:     bundle.Text("vision.example.com:443"),
				},
			},
			{
				ID:       []byte("p-xhttp-packet"),
				Protocol: compile.ProtoVLESS,
				Params: map[string]bundle.Scalar{
					compile.ParamSecurity: bundle.Text("reality"),
					compile.ParamSNI:      bundle.Text("xhttp.example.com"),
					compile.ParamNetwork:  bundle.Text("xhttp"),
					compile.ParamPath:     bundle.Text("/xp"),
					compile.ParamMode:     bundle.Text("packet-up"),
					compile.ParamDest:     bundle.Text("xhttp.example.com:443"),
				},
			},
			{
				ID:       []byte("p-xhttp-stream"),
				Protocol: compile.ProtoVLESS,
				Params: map[string]bundle.Scalar{
					compile.ParamSecurity: bundle.Text("reality"),
					compile.ParamSNI:      bundle.Text("xhttp-s.example.com"),
					compile.ParamNetwork:  bundle.Text("xhttp"),
					compile.ParamPath:     bundle.Text("/xs"),
					compile.ParamMode:     bundle.Text("stream-up"),
				},
			},
		},
		Users: []compile.User{
			{ID: userID, Status: compile.UserActive, CredGen: 0},
		},
		Devices: []compile.Device{
			{ID: devID, User: userID, Slot: 0, SlotGen: 0},
		},
		Leases: []compile.Lease{
			{
				ID:      bytes.Repeat([]byte{0x55}, 32),
				Node:    nodeE,
				UID:     uidE,
				Slot:    0,
				SlotGen: 0,
				IPv4:    alloc.IPv4,
				HLC:     hlc.New((nowSec-100)*1000, 0).Uint64(),
				Author:  bytes.Repeat([]byte{0x66}, 32),
				OpHash:  bytes.Repeat([]byte{0x77}, 32),
			},
		},
	}

	_ = exitAddr
	viewIn := compile.ViewInput{
		Variant:     bundle.VariantLogical,
		Bucket:      bucket,
		Paths:       []bundle.ModelPath{{ID: []byte("path-ex"), Entry: nodeE, Exit: nodeX, Hops: [][]byte{nodeX}}},
		ExitClasses: []bundle.ExitClass{{Name: "generic", Exits: [][]byte{nodeX}}},
		Tactics: bundle.Tactics{
			SoftExpiryMs: 259_200_000,
			Probe:        bundle.ProbeBudget{HandshakesPerHour: 30, BytesPerHour: 1 << 20, ParallelTLSPerSNI: 1, StaggerMs: 250, NewTLSIntervalMs: 60_000},
			Switching:    bundle.Switching{UpgradeGainPPM: 150_000, UpgradeHoldMs: 300_000, MinPathLifeMs: 600_000, FreezeMs: 10_000, MaxHops: 3},
		},
		ProbeSink: &bundle.ProbeSink{Port: 18480},
	}

	return st, sec, devID, viewIn, nowSec
}

func TestCompileToPathconfRoundTrip(t *testing.T) {
	spki := bytes.Repeat([]byte{0x30}, 44)
	st, sec, devID, viewIn, nowSec := buildCompileFixture(t, true, spki)

	rawView, rawCreds, err := compile.DeviceBundle(st, sec, devID, viewIn, nowSec)
	if err != nil {
		t.Fatalf("compile.DeviceBundle: %v", err)
	}

	// Verify canonical CBOR round-trip and spec §6.1/§6.2 checks via ViewFixture.
	fixBytes, err := (&bundle.ViewFixture{Version: 1, View: *rawView, Creds: *rawCreds}).Encode()
	if err != nil {
		t.Fatalf("ViewFixture.Encode: %v", err)
	}
	fix, err := bundle.CheckFixture(fixBytes, devID)
	if err != nil {
		t.Fatalf("bundle.CheckFixture: %v", err)
	}

	// Server-only param "dest" must never be projected into ClientView.
	for _, ep := range fix.View.Entries {
		if _, hasDest := ep.Transport.Params[compile.ParamDest]; hasDest {
			t.Fatalf("entry %q leaked server-only param %q", ep.Ref, compile.ParamDest)
		}
	}

	nowHLC := hlc.New(nowSec*1000, 0).Uint64()
	cfg, err := FromBundle(&fix.View, &fix.Creds, nowHLC)
	if err != nil {
		t.Fatalf("FromBundle: %v", err)
	}

	// AWG is skipped because client/engine only builds outbounds; all 4 sing-box
	// transports must survive round-trip.
	var gotIDs []string
	byID := map[string]Entry{}
	for _, p := range cfg.Paths {
		// The fixture view issues the chain E→X (path-ex): every entry of E
		// is a two-hop path to X.
		id, ok := strings.CutSuffix(string(p.ID), "@path-ex")
		if !ok || p.Exit == "" || p.Exit == p.Entry {
			t.Fatalf("path %q is not the issued chain: %+v", p.ID, p)
		}
		gotIDs = append(gotIDs, id)
		byID[id] = p
	}
	wantIDs := []string{"e-hy2", "e-vision", "e-xhttp-packet", "e-xhttp-stream"}
	if !slices.Equal(gotIDs, wantIDs) {
		t.Fatalf("paths = %v, want %v", gotIDs, wantIDs)
	}

	// 1. Hysteria2: SPKI hashed to certificate_public_key_sha256, UDP=true.
	hy2 := byID["e-hy2"]
	if hy2.Transport != TrHysteria2 || !hy2.UDP {
		t.Fatalf("hy2 entry = %+v", hy2)
	}
	var hy2Ob map[string]any
	if err := json.Unmarshal(hy2.Outbound, &hy2Ob); err != nil {
		t.Fatal(err)
	}
	spkiSum := sha256.Sum256(spki)
	wantPin := base64.StdEncoding.EncodeToString(spkiSum[:])
	hy2Pins := hy2Ob["tls"].(map[string]any)["certificate_public_key_sha256"].([]any)
	if len(hy2Pins) != 1 || hy2Pins[0] != wantPin {
		t.Fatalf("hy2 pins = %v, want [%q]", hy2Pins, wantPin)
	}

	// 2. VLESS Reality/Vision: pbk base64url, sid hex, fp preserved.
	vis := byID["e-vision"]
	if vis.Transport != TrRealityVision || vis.UDP {
		t.Fatalf("vision entry = %+v", vis)
	}
	var visOb map[string]any
	if err := json.Unmarshal(vis.Outbound, &visOb); err != nil {
		t.Fatal(err)
	}
	visTLS := visOb["tls"].(map[string]any)
	visReality := visTLS["reality"].(map[string]any)
	if visReality["public_key"] != base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0x11}, 32)) {
		t.Fatalf("vision pbk = %v", visReality["public_key"])
	}
	if visReality["short_id"] != hex.EncodeToString([]byte{0xab, 0xcd}) {
		t.Fatalf("vision sid = %v", visReality["short_id"])
	}
	if visTLS["utls"].(map[string]any)["fingerprint"] != "firefox" {
		t.Fatalf("vision fp = %v", visTLS["utls"])
	}

	// 3 & 4. VLESS XHTTP packet-up and stream-up: no flow, xhttp transport preserved.
	for _, tc := range []struct {
		id, tr, mode, path string
	}{
		{"e-xhttp-packet", TrXHTTPPacket, "packet-up", "/xp"},
		{"e-xhttp-stream", TrXHTTPStream, "stream-up", "/xs"},
	} {
		ep := byID[tc.id]
		if ep.Transport != tc.tr || ep.UDP {
			t.Fatalf("%s entry = %+v, want transport %q", tc.id, ep, tc.tr)
		}
		var ob map[string]any
		if err := json.Unmarshal(ep.Outbound, &ob); err != nil {
			t.Fatal(err)
		}
		if _, hasFlow := ob["flow"]; hasFlow {
			t.Fatalf("%s must not set flow", tc.id)
		}
		tr := ob["transport"].(map[string]any)
		if tr["type"] != "xhttp" || tr["mode"] != tc.mode || tr["path"] != tc.path {
			t.Fatalf("%s transport = %v", tc.id, tr)
		}
	}

	// Probe target falls back to exit node overlay address + ProbeSink.Port.
	if cfg.Probe.Target != "100.64.0.2:18480" {
		t.Fatalf("probe target = %q, want 100.64.0.2:18480", cfg.Probe.Target)
	}

	// Endpoints, Candidates, MarkedResolver all succeed.
	eps, err := cfg.Endpoints()
	if err != nil || len(eps) != 4 {
		t.Fatalf("Endpoints() = %v, %v (want 4 endpoints)", eps, err)
	}
	if cands := cfg.Candidates(); len(cands) != 4 {
		t.Fatalf("Candidates() = %d, want 4", len(cands))
	}
}

func TestCompileToPathconfAWGOnlySkippedWithReason(t *testing.T) {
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

	_, err = FromBundle(view, devCreds, hlc.New(nowSec*1000, 0).Uint64())
	if err == nil {
		t.Fatal("expected error for AWG-only bundle")
	}
	if !strings.Contains(err.Error(), "awg is not supported by client/engine") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestCompileToPathconfHysteria2WithoutSPKISkipped(t *testing.T) {
	st, sec, devID, viewIn, nowSec := buildCompileFixture(t, true, nil)
	view, devCreds, err := compile.DeviceBundle(st, sec, devID, viewIn, nowSec)
	if err != nil {
		t.Fatalf("compile.DeviceBundle: %v", err)
	}
	cfg, err := FromBundle(view, devCreds, hlc.New(nowSec*1000, 0).Uint64())
	if err != nil {
		t.Fatalf("FromBundle: %v", err)
	}
	for _, p := range cfg.Paths {
		if p.Transport == TrHysteria2 {
			t.Fatalf("hysteria2 without spki must be skipped, got %+v", p)
		}
	}
	if len(cfg.Paths) != 3 {
		t.Fatalf("paths = %d, want 3 (vision + 2 xhttp)", len(cfg.Paths))
	}
}

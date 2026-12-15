//go:build with_utls && with_quic && with_xhttp

package engine_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"net/netip"
	"testing"

	"meshvpn.local/client/engine"
	"meshvpn.local/client/pathconf"
	"meshvpn.local/core/bundle"
	"meshvpn.local/core/compile"
	"meshvpn.local/core/creds"
	"meshvpn.local/core/hlc"
	"meshvpn.local/core/path"
)

func testSPKIAndPin(t *testing.T) (pin, spki []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(der)
	return sum[:], der
}

func TestEngineAcceptsCompiledOutbounds(t *testing.T) {
	const nowSec int64 = 1_765_000_600
	netID := bytes.Repeat([]byte{0x91}, 32)
	master := bytes.Repeat([]byte{0x42}, 32)
	nodeE := bytes.Repeat([]byte{0xe1}, 32)
	nodeX := bytes.Repeat([]byte{0xe2}, 32)
	userID := bytes.Repeat([]byte{0xa1}, 16)
	devID := []byte("dev-engine-rt")
	bucket := []byte("default")
	pin, spki := testSPKIAndPin(t)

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

	entryAddr := netip.MustParseAddr("192.0.2.10")
	st := &compile.State{
		NetworkID:     netID,
		OverlayPrefix: netip.MustParsePrefix("100.64.0.0/10"),
		Nodes: []compile.Node{
			{
				ID:      nodeE,
				Roles:   []string{compile.RoleEntry},
				Overlay: netip.MustParseAddr("100.64.0.1"),
				Endpoints: []compile.Endpoint{
					{Ref: []byte("e-hy2"), Address: entryAddr, Port: 8443, Profile: []byte("p-hy2"), Bucket: bucket},
					{Ref: []byte("e-vision"), Address: entryAddr, Port: 443, Profile: []byte("p-vision"), Bucket: bucket},
					{Ref: []byte("e-xhttp-packet"), Address: entryAddr, Port: 2053, Profile: []byte("p-xhttp-packet"), Bucket: bucket},
					{Ref: []byte("e-xhttp-stream"), Address: entryAddr, Port: 2083, Profile: []byte("p-xhttp-stream"), Bucket: bucket},
				},
				Reality: &compile.RealityPub{
					PublicKey: bytes.Repeat([]byte{0x11}, 32),
					ShortIDs:  [][]byte{{0xab, 0xcd}},
				},
				Hysteria2: &compile.Hysteria2Pub{
					CertSHA256: pin,
					PublicKey:  spki,
				},
			},
			{
				ID:      nodeX,
				Roles:   []string{compile.RoleExit},
				Overlay: netip.MustParseAddr("100.64.0.2"),
			},
		},
		Profiles: []compile.Profile{
			{
				ID:       []byte("p-hy2"),
				Protocol: compile.ProtoHysteria2,
				Params:   map[string]bundle.Scalar{compile.ParamSNI: bundle.Text("hy2.example.org")},
			},
			{
				ID:       []byte("p-vision"),
				Protocol: compile.ProtoVLESS,
				Params: map[string]bundle.Scalar{
					compile.ParamSecurity: bundle.Text("reality"),
					compile.ParamSNI:      bundle.Text("vision.example.com"),
					compile.ParamFlow:     bundle.Text("xtls-rprx-vision"),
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
		Users:   []compile.User{{ID: userID, Status: compile.UserActive}},
		Devices: []compile.Device{{ID: devID, User: userID}},
	}

	viewIn := compile.ViewInput{
		Variant:     bundle.VariantLogical,
		Bucket:      bucket,
		Paths:       []bundle.ModelPath{{ID: []byte("path-ex"), Entry: nodeE, Exit: nodeX, Hops: [][]byte{nodeX}}},
		ExitClasses: []bundle.ExitClass{{Name: "generic", Exits: [][]byte{nodeX}}},
		Tactics:     bundle.Tactics{Switching: bundle.Switching{MaxHops: 3}},
		ProbeSink:   &bundle.ProbeSink{Port: 18480},
	}

	view, devCreds, err := compile.DeviceBundle(st, sec, devID, viewIn, nowSec)
	if err != nil {
		t.Fatalf("compile.DeviceBundle: %v", err)
	}

	// Also append a Trojan entry (core/compile skips trojan in v0) and Hysteria2
	// with salamander obfs_password to verify sing-box accepts those outbounds too.
	view.Entries = append(view.Entries, bundle.EntryPoint{
		Ref:     []byte("e-trojan"),
		Node:    nodeE,
		Bucket:  bucket,
		Address: entryAddr.AsSlice(),
		Port:    8444,
		Transport: bundle.Transport{
			Protocol: "trojan",
			Params: map[string]bundle.Scalar{
				"sni":  bundle.Text("tr.example.org"),
				"fp":   bundle.Text("chrome"),
				"pin":  bundle.Bytes(pin),
				"spki": bundle.Bytes(spki),
			},
		},
	})
	devCreds.Creds = append(devCreds.Creds, bundle.NodeCred{
		Target: []byte("e-trojan"),
		Secret: []byte("trojan-secret-pass"),
	})
	for i := range view.Entries {
		if view.Entries[i].Transport.Protocol == "hysteria2" {
			view.Entries[i].Transport.Params["obfs"] = bundle.Text("salamander")
			view.Entries[i].Transport.Params["obfs_password"] = bundle.Text("salamander-pass")
		}
	}

	cfg, err := pathconf.FromBundle(view, devCreds, hlc.New(nowSec*1000, 0).Uint64())
	if err != nil {
		t.Fatalf("pathconf.FromBundle: %v", err)
	}
	if len(cfg.Paths) != 5 {
		t.Fatalf("paths = %d, want 5", len(cfg.Paths))
	}

	cands := cfg.Candidates()
	specs := make([]path.PathSpec, len(cands))
	for i, c := range cands {
		specs[i] = c.Spec
	}

	dec := &switchDecider{d: path.Decision{Path: specs[0].ID}}
	eng, err := engine.New(engine.Config{
		Decider:     dec,
		Resolver:    cfg.MarkedResolver(0),
		ProbeTarget: cfg.Probe.Target,
		LogLevel:    "error",
	})
	if err != nil {
		t.Fatalf("engine.New: %v", err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		for range eng.Events() { //nolint:revive // drain
		}
	}()
	t.Cleanup(func() {
		_ = eng.Shutdown()
		<-done
	})

	if err := eng.EnsurePaths(context.Background(), specs); err != nil {
		t.Fatalf("EnsurePaths: %v", err)
	}
	if err := eng.Start(); err != nil {
		t.Fatalf("engine.Start: %v", err)
	}
}

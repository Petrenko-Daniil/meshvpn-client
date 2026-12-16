package pathconf

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/netip"
	"strings"
	"testing"

	"meshvpn.local/core/bundle"
)

func TestFromBundle(t *testing.T) {
	now := uint64(2000) << 16
	expired := uint64(1000) << 16
	future := uint64(5000) << 16

	view := &bundle.ClientView{
		Version:  1,
		DeviceID: []byte("dev-1"),
		Bucket:   []byte("default"),
		Entries: []bundle.EntryPoint{
			{
				Ref:     []byte("s4/reality"),
				Node:    []byte("s4"),
				Bucket:  []byte("default"),
				Address: []byte{198, 51, 100, 4},
				Port:    443,
				Transport: bundle.Transport{
					Protocol: "vless",
					Params: map[string]bundle.Scalar{
						"security": bundle.Text("reality"),
						"sni":      bundle.Text("www.example.com"),
						"flow":     bundle.Text("xtls-rprx-vision"),
						"pbk":      bundle.Bytes(bytes.Repeat([]byte{0x3a}, 32)),
						"sid":      bundle.Bytes([]byte{0xaa, 0xbb, 0xcc, 0xdd}),
					},
				},
			},
			{
				Ref:     []byte("s5/hy2"),
				Node:    []byte("s5"),
				Bucket:  []byte("default"),
				Address: []byte{198, 51, 100, 5},
				Port:    8443,
				Transport: bundle.Transport{
					Protocol: "hysteria2",
					Params: map[string]bundle.Scalar{
						"sni":  bundle.Text("www.example.org"),
						"pin":  bundle.Bytes(bytes.Repeat([]byte{0x22}, 32)),
						"spki": bundle.Bytes(bytes.Repeat([]byte{0x30}, 44)),
					},
				},
			},
			{
				Ref:     []byte("s5/xhttp"),
				Node:    []byte("s5"),
				Bucket:  []byte("default"),
				Address: []byte{198, 51, 100, 5},
				Port:    443,
				Transport: bundle.Transport{
					Protocol: "vless",
					Params: map[string]bundle.Scalar{
						"network":  bundle.Text("xhttp"),
						"mode":     bundle.Text("packet-up"),
						"path":     bundle.Text("/x7"),
						"security": bundle.Text("tls"),
						"sni":      bundle.Text("cdn.example.net"),
					},
				},
			},
			{
				Ref:      []byte("s6/expired"),
				Node:     []byte("s6"),
				Bucket:   []byte("default"),
				Address:  []byte{198, 51, 100, 6},
				Port:     443,
				NotAfter: expired,
				Transport: bundle.Transport{
					Protocol: "vless",
				},
			},
		},
		Nodes: []bundle.LogicalNode{
			{Ref: []byte("s4"), Overlay: []byte{0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 4}, Caps: 5},
			{Ref: []byte("s5"), Overlay: []byte{0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 5}, Caps: 7},
			{Ref: []byte("s6"), Overlay: []byte{0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 6}, Caps: 5},
		},
		Paths: []bundle.CandidatePath{
			{
				ID:       []byte("p1"),
				Entry:    []byte("s4"),
				Exit:     []byte("s4"),
				Estimate: &bundle.Estimate{RTTp50: 42, NotAfter: future},
			},
		},
		Tactics: bundle.Tactics{
			SoftExpiryMs: 3600000,
			Switching:    bundle.Switching{MaxHops: 3},
		},
		ProbeSink: &bundle.ProbeSink{
			Address: []byte{127, 0, 0, 1},
			Port:    18480,
		},
	}

	creds := &bundle.DeviceCreds{
		Version:  1,
		DeviceID: []byte("dev-1"),
		Creds: []bundle.NodeCred{
			{Target: []byte("s4/reality"), Secret: bytes.Repeat([]byte{0x11}, 16)},
			{Target: []byte("s5/hy2"), Secret: []byte("example-password-123456")},
			{Target: []byte("s5/xhttp"), Secret: bytes.Repeat([]byte{0x22}, 16)},
			{Target: []byte("s6/expired"), Secret: bytes.Repeat([]byte{0x33}, 16)},
		},
	}

	cfg, err := FromBundle(view, creds, now)
	if err != nil {
		t.Fatalf("FromBundle: %v", err)
	}
	if len(cfg.Paths) != 3 {
		t.Fatalf("paths = %d, want 3 (expired entry must be filtered)", len(cfg.Paths))
	}
	if cfg.Paths[0].Transport != TrRealityVision || cfg.Paths[0].PriorMS != 42 {
		t.Fatalf("path 0 = %+v, want reality-vision prior 42", cfg.Paths[0])
	}
	if cfg.Paths[1].Transport != TrHysteria2 || !cfg.Paths[1].UDP {
		t.Fatalf("path 1 = %+v, want hysteria2 UDP=true", cfg.Paths[1])
	}
	if cfg.Paths[2].Transport != TrXHTTPPacket {
		t.Fatalf("path 2 = %+v, want xhttp-packet-up", cfg.Paths[2])
	}
	if cfg.Probe.Target != "127.0.0.1:18480" || cfg.Probe.LightPath != "/generate_204" || cfg.Probe.DeepPath != "/bytes/%d" {
		t.Fatalf("probe = %+v", cfg.Probe)
	}

	eps, err := cfg.Endpoints()
	if err != nil {
		t.Fatalf("Endpoints: %v", err)
	}
	if len(eps) != 3 {
		t.Fatalf("endpoints = %v, want 3", eps)
	}
	for _, ep := range eps {
		if ep.Addr == netip.MustParseAddr("198.51.100.6") {
			t.Fatalf("expired entry leaked into Endpoints: %v", ep)
		}
	}

	cands := cfg.Candidates()
	if len(cands) != 3 {
		t.Fatalf("candidates = %d, want 3", len(cands))
	}
	marked := cfg.MarkedResolver(0x4d56)
	hops, err := marked(cands[0].Spec)
	if err != nil {
		t.Fatalf("MarkedResolver: %v", err)
	}
	var ob map[string]any
	if err := json.Unmarshal(hops[0], &ob); err != nil {
		t.Fatal(err)
	}
	if ob["routing_mark"] != float64(0x4d56) {
		t.Fatalf("routing_mark = %v, want %d", ob["routing_mark"], 0x4d56)
	}
}

func TestFromBundleNoUsableEntries(t *testing.T) {
	view := &bundle.ClientView{
		Version:  1,
		DeviceID: []byte("dev-1"),
		Bucket:   []byte("default"),
		Entries:  []bundle.EntryPoint{},
		Nodes:    []bundle.LogicalNode{},
		Tactics:  bundle.Tactics{Switching: bundle.Switching{MaxHops: 3}},
	}
	creds := &bundle.DeviceCreds{Version: 1, DeviceID: []byte("dev-1")}
	if _, err := FromBundle(view, creds, 1<<16); !errors.Is(err, ErrNoCredentials) {
		t.Fatalf("empty entries: err = %v, want ErrNoCredentials", err)
	}
	// An entry without our credentials (a revoked device) is the same.
	view, creds = singleEntryBundle("vless", nil, []byte("secret"))
	creds.Creds = nil
	if _, err := FromBundle(view, creds, 1<<16); !errors.Is(err, ErrNoCredentials) {
		t.Fatalf("no credentials: err = %v, want ErrNoCredentials", err)
	}
	// An entry we cannot compile is not.
	view, creds = singleEntryBundle("no-such-protocol", nil, []byte("secret"))
	if _, err := FromBundle(view, creds, 1<<16); err == nil || errors.Is(err, ErrNoCredentials) {
		t.Fatalf("uncompilable entry: err = %v", err)
	}
}

func singleEntryBundle(proto string, params map[string]bundle.Scalar, secret []byte) (*bundle.ClientView, *bundle.DeviceCreds) {
	view := &bundle.ClientView{
		Version:  1,
		DeviceID: []byte("dev-1"),
		Bucket:   []byte("default"),
		Entries: []bundle.EntryPoint{
			{
				Ref:       []byte("n1/ep"),
				Node:      []byte("n1"),
				Bucket:    []byte("default"),
				Address:   []byte{198, 51, 100, 10},
				Port:      443,
				Transport: bundle.Transport{Protocol: proto, Params: params},
			},
		},
		Nodes: []bundle.LogicalNode{
			{Ref: []byte("n1"), Overlay: []byte{0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}, Caps: 5},
		},
		Tactics: bundle.Tactics{Switching: bundle.Switching{MaxHops: 3}},
	}
	creds := &bundle.DeviceCreds{
		Version:  1,
		DeviceID: []byte("dev-1"),
		Creds:    []bundle.NodeCred{{Target: []byte("n1/ep"), Secret: secret}},
	}
	return view, creds
}

func decodeOutbound(t *testing.T, f *File, idx int) map[string]any {
	t.Helper()
	var ob map[string]any
	if err := json.Unmarshal(f.Paths[idx].Outbound, &ob); err != nil {
		t.Fatalf("unmarshal outbound %d: %v", idx, err)
	}
	return ob
}

func TestFromBundleCanonicalParams(t *testing.T) {
	now := uint64(2000) << 16
	pin := bytes.Repeat([]byte{0x44}, 32)
	spki := bytes.Repeat([]byte{0x30}, 44)
	spkiHash := sha256.Sum256(spki)
	wantSPKIB64 := base64.StdEncoding.EncodeToString(spkiHash[:])

	t.Run("hysteria2 pin, spki, and salamander obfs", func(t *testing.T) {
		v, c := singleEntryBundle("hysteria2", map[string]bundle.Scalar{
			"sni":           bundle.Text("hy2.example.org"),
			"pin":           bundle.Bytes(pin),
			"spki":          bundle.Bytes(spki),
			"obfs":          bundle.Text("salamander"),
			"obfs_password": bundle.Text("sal-secret-123"),
		}, []byte("hy2-password"))
		f, err := FromBundle(v, c, now)
		if err != nil {
			t.Fatalf("FromBundle: %v", err)
		}
		ob := decodeOutbound(t, f, 0)
		tlsMap := ob["tls"].(map[string]any)
		if tlsMap["server_name"] != "hy2.example.org" {
			t.Fatalf("server_name = %v", tlsMap["server_name"])
		}
		if _, hasInsecure := tlsMap["insecure"]; hasInsecure {
			t.Fatal("insecure must never be emitted")
		}
		pins := tlsMap["certificate_public_key_sha256"].([]any)
		if len(pins) != 1 || pins[0] != wantSPKIB64 {
			t.Fatalf("certificate_public_key_sha256 = %v, want [%q]", pins, wantSPKIB64)
		}
		obfs := ob["obfs"].(map[string]any)
		if obfs["type"] != "salamander" || obfs["password"] != "sal-secret-123" {
			t.Fatalf("obfs = %v", obfs)
		}
	})

	t.Run("trojan with spki, pin, sni, fp", func(t *testing.T) {
		v, c := singleEntryBundle("trojan", map[string]bundle.Scalar{
			"sni":  bundle.Text("tr.example.org"),
			"fp":   bundle.Text("firefox"),
			"pin":  bundle.Bytes(pin),
			"spki": bundle.Bytes(spki),
		}, []byte("trojan-password"))
		f, err := FromBundle(v, c, now)
		if err != nil {
			t.Fatalf("FromBundle: %v", err)
		}
		if f.Paths[0].Transport != "trojan" || f.Paths[0].UDP {
			t.Fatalf("path = %+v", f.Paths[0])
		}
		ob := decodeOutbound(t, f, 0)
		tlsMap := ob["tls"].(map[string]any)
		if tlsMap["server_name"] != "tr.example.org" {
			t.Fatalf("server_name = %v", tlsMap["server_name"])
		}
		utlsMap := tlsMap["utls"].(map[string]any)
		if utlsMap["fingerprint"] != "firefox" || utlsMap["enabled"] != true {
			t.Fatalf("utls = %v", utlsMap)
		}
		pins := tlsMap["certificate_public_key_sha256"].([]any)
		if len(pins) != 1 || pins[0] != wantSPKIB64 {
			t.Fatalf("certificate_public_key_sha256 = %v, want [%q]", pins, wantSPKIB64)
		}
	})

	t.Run("trojan webpki without pin or spki", func(t *testing.T) {
		v, c := singleEntryBundle("trojan", map[string]bundle.Scalar{
			"sni": bundle.Text("tr.example.org"),
		}, []byte("trojan-password"))
		f, err := FromBundle(v, c, now)
		if err != nil {
			t.Fatalf("FromBundle: %v", err)
		}
		ob := decodeOutbound(t, f, 0)
		tlsMap := ob["tls"].(map[string]any)
		if _, has := tlsMap["certificate_public_key_sha256"]; has {
			t.Fatal("unexpected spki pin")
		}
	})

	t.Run("vless reality defaults flow and fp when omitted", func(t *testing.T) {
		v, c := singleEntryBundle("vless", map[string]bundle.Scalar{
			"security": bundle.Text("reality"),
			"sni":      bundle.Text("www.example.com"),
			"pbk":      bundle.Bytes(bytes.Repeat([]byte{0x55}, 32)),
			"sid":      bundle.Bytes([]byte{0x01, 0x02}),
		}, bytes.Repeat([]byte{0x11}, 16))
		f, err := FromBundle(v, c, now)
		if err != nil {
			t.Fatalf("FromBundle: %v", err)
		}
		if f.Paths[0].Transport != TrRealityVision {
			t.Fatalf("transport = %q, want %q", f.Paths[0].Transport, TrRealityVision)
		}
		ob := decodeOutbound(t, f, 0)
		if ob["flow"] != "xtls-rprx-vision" {
			t.Fatalf("flow = %v, want xtls-rprx-vision", ob["flow"])
		}
		utls := ob["tls"].(map[string]any)["utls"].(map[string]any)
		if utls["fingerprint"] != "chrome" {
			t.Fatalf("fp = %v, want chrome", utls["fingerprint"])
		}
	})

	t.Run("vless xhttp reality and defaults", func(t *testing.T) {
		v, c := singleEntryBundle("vless", map[string]bundle.Scalar{
			"network":  bundle.Text("xhttp"),
			"security": bundle.Text("reality"),
			"sni":      bundle.Text("www.example.com"),
			"pbk":      bundle.Bytes(bytes.Repeat([]byte{0x55}, 32)),
			"sid":      bundle.Bytes([]byte{0xab, 0xcd}),
		}, bytes.Repeat([]byte{0x11}, 16))
		f, err := FromBundle(v, c, now)
		if err != nil {
			t.Fatalf("FromBundle: %v", err)
		}
		if f.Paths[0].Transport != TrXHTTPPacket {
			t.Fatalf("transport = %q, want %q", f.Paths[0].Transport, TrXHTTPPacket)
		}
		ob := decodeOutbound(t, f, 0)
		if _, hasFlow := ob["flow"]; hasFlow {
			t.Fatal("xhttp outbound must not set flow")
		}
		tr := ob["transport"].(map[string]any)
		if tr["type"] != "xhttp" || tr["path"] != "/" || tr["mode"] != "packet-up" {
			t.Fatalf("transport = %v", tr)
		}
	})
}

func TestFromBundleRejectsInvalidParamsAndDropsLegacyAliases(t *testing.T) {
	now := uint64(2000) << 16
	pin := bytes.Repeat([]byte{0x44}, 32)
	spki := bytes.Repeat([]byte{0x30}, 44)
	uuid16 := bytes.Repeat([]byte{0x11}, 16)

	cases := []struct {
		name    string
		proto   string
		params  map[string]bundle.Scalar
		secret  []byte
		wantErr string
	}{
		{
			name:  "awg without tunnel address",
			proto: "awg",
			params: map[string]bundle.Scalar{
				"pbk": bundle.Bytes(bytes.Repeat([]byte{0x66}, 32)),
				"mtu": bundle.Uint(1420),
			},
			secret:  bytes.Repeat([]byte{0x77}, 32),
			wantErr: "awg",
		},
		{
			name:  "hysteria2 missing pin",
			proto: "hysteria2",
			params: map[string]bundle.Scalar{
				"sni":  bundle.Text("hy2.example.org"),
				"spki": bundle.Bytes(spki),
			},
			secret:  []byte("pw"),
			wantErr: "pin",
		},
		{
			name:  "hysteria2 bad pin length",
			proto: "hysteria2",
			params: map[string]bundle.Scalar{
				"pin":  bundle.Bytes(pin[:31]),
				"spki": bundle.Bytes(spki),
			},
			secret:  []byte("pw"),
			wantErr: "pin",
		},
		{
			name:  "hysteria2 pin without spki",
			proto: "hysteria2",
			params: map[string]bundle.Scalar{
				"sni": bundle.Text("hy2.example.org"),
				"pin": bundle.Bytes(pin),
			},
			secret:  []byte("pw"),
			wantErr: "spki",
		},
		{
			name:  "hysteria2 empty spki",
			proto: "hysteria2",
			params: map[string]bundle.Scalar{
				"pin":  bundle.Bytes(pin),
				"spki": bundle.Bytes(nil),
			},
			secret:  []byte("pw"),
			wantErr: "spki",
		},
		{
			name:  "hysteria2 salamander without password",
			proto: "hysteria2",
			params: map[string]bundle.Scalar{
				"pin":  bundle.Bytes(pin),
				"spki": bundle.Bytes(spki),
				"obfs": bundle.Text("salamander"),
			},
			secret:  []byte("pw"),
			wantErr: "obfs_password",
		},
		{
			name:  "hysteria2 unknown obfs",
			proto: "hysteria2",
			params: map[string]bundle.Scalar{
				"pin":  bundle.Bytes(pin),
				"spki": bundle.Bytes(spki),
				"obfs": bundle.Text("xor"),
			},
			secret:  []byte("pw"),
			wantErr: "obfs",
		},
		{
			name:  "trojan pin without spki",
			proto: "trojan",
			params: map[string]bundle.Scalar{
				"sni": bundle.Text("tr.example.org"),
				"pin": bundle.Bytes(pin),
			},
			secret:  []byte("pw"),
			wantErr: "spki",
		},
		{
			name:  "vless xhttp with flow rejected",
			proto: "vless",
			params: map[string]bundle.Scalar{
				"network":  bundle.Text("xhttp"),
				"security": bundle.Text("tls"),
				"flow":     bundle.Text("xtls-rprx-vision"),
			},
			secret:  uuid16,
			wantErr: "flow",
		},
		{
			name:  "legacy aliases dropped",
			proto: "vless",
			params: map[string]bundle.Scalar{
				"security":    bundle.Text("reality"),
				"server_name": bundle.Text("www.example.com"),
				"public_key":  bundle.Bytes(bytes.Repeat([]byte{0x55}, 32)),
				"short_id":    bundle.Bytes([]byte{0x01, 0x02}),
				"fingerprint": bundle.Text("chrome"),
			},
			secret:  uuid16,
			wantErr: "sni",
		},
		{
			name:  "legacy transport alias dropped",
			proto: "vless",
			params: map[string]bundle.Scalar{
				"transport": bundle.Text("xhttp"),
				"security":  bundle.Text("tls"),
			},
			secret:  uuid16,
			wantErr: "security=reality",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			v, c := singleEntryBundle(tc.proto, tc.params, tc.secret)
			_, err := FromBundle(v, c, now)
			if err == nil {
				t.Fatalf("expected error containing %q, got nil", tc.wantErr)
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("error = %q, want substring %q", err.Error(), tc.wantErr)
			}
		})
	}
}

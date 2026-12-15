package pathconf

import (
	"bytes"
	"encoding/json"
	"net/netip"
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
						"sni": bundle.Text("www.example.org"),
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
	if _, err := FromBundle(view, creds, 1<<16); err == nil {
		t.Fatal("expected error for empty entries")
	}
}

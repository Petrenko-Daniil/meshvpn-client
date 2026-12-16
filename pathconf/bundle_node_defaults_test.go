package pathconf

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"testing"

	"meshvpn.local/core/bundle"
)

// Entries as meshd projects them from minimal profiles (MVP acceptance,
// issue #6): Reality without "flow" must dial with the Vision flow the node
// requires, and Hysteria2 must pin the node's self-signed certificate by its
// SPKI instead of verifying it against system roots.
func TestFromBundleNodeDefaults(t *testing.T) {
	spki := bytes.Repeat([]byte{0x30}, 91)
	view := &bundle.ClientView{
		Version: 1, DeviceID: []byte("dev-1"), Bucket: []byte("default"),
		Entries: []bundle.EntryPoint{
			{
				Ref: []byte("n1/reality"), Node: []byte("n1"), Bucket: []byte("default"),
				Address: []byte{198, 51, 100, 7}, Port: 18101,
				Transport: bundle.Transport{Protocol: "vless", Params: map[string]bundle.Scalar{
					"security": bundle.Text("reality"),
					"sni":      bundle.Text("www.example.com"),
					"pbk":      bundle.Bytes(bytes.Repeat([]byte{0x3a}, 32)),
					"sid":      bundle.Bytes([]byte{0xaa, 0xbb}),
				}},
			},
			{
				Ref: []byte("n1/hy2"), Node: []byte("n1"), Bucket: []byte("default"),
				Address: []byte{198, 51, 100, 7}, Port: 18103,
				Transport: bundle.Transport{Protocol: "hysteria2", Params: map[string]bundle.Scalar{
					"pin":  bundle.Bytes(bytes.Repeat([]byte{0x01}, 32)),
					"spki": bundle.Bytes(spki),
				}},
			},
		},
		Nodes:   []bundle.LogicalNode{{Ref: []byte("n1"), Caps: 5}},
		Tactics: bundle.Tactics{SoftExpiryMs: 3600000, Switching: bundle.Switching{MaxHops: 3}},
	}
	creds := &bundle.DeviceCreds{Version: 1, DeviceID: []byte("dev-1"), Creds: []bundle.NodeCred{
		{Target: []byte("n1/reality"), Secret: bytes.Repeat([]byte{0x11}, 16)},
		{Target: []byte("n1/hy2"), Secret: []byte("example-password-123456")},
	}}
	cfg, err := FromBundle(view, creds, uint64(2000)<<16)
	if err != nil {
		t.Fatalf("FromBundle: %v", err)
	}
	if len(cfg.Paths) != 2 {
		t.Fatalf("paths = %d, want 2", len(cfg.Paths))
	}
	var reality, hy2 map[string]any
	if err := json.Unmarshal(cfg.Paths[0].Outbound, &reality); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(cfg.Paths[1].Outbound, &hy2); err != nil {
		t.Fatal(err)
	}
	if reality["flow"] != "xtls-rprx-vision" || cfg.Paths[0].Transport != TrRealityVision {
		t.Fatalf("reality flow = %v transport = %q, want xtls-rprx-vision", reality["flow"], cfg.Paths[0].Transport)
	}
	pin := sha256.Sum256(spki)
	tlsObj, _ := hy2["tls"].(map[string]any)
	pins, _ := tlsObj["certificate_public_key_sha256"].([]any)
	if len(pins) != 1 || pins[0] != base64.StdEncoding.EncodeToString(pin[:]) {
		t.Fatalf("hysteria2 tls = %v, want SPKI pin", tlsObj)
	}
	if _, insecure := tlsObj["insecure"]; insecure {
		t.Fatal("hysteria2 must not be insecure")
	}
}

package pathconf

import (
	"bytes"
	"testing"

	"meshvpn.local/core/bundle"
	"meshvpn.local/core/path"
)

func chainView() (*bundle.ClientView, *bundle.DeviceCreds) {
	reality := bundle.Transport{
		Protocol: "vless",
		Params: map[string]bundle.Scalar{
			"security": bundle.Text("reality"),
			"sni":      bundle.Text("www.example.com"),
			"flow":     bundle.Text("xtls-rprx-vision"),
			"pbk":      bundle.Bytes(bytes.Repeat([]byte{0x3a}, 32)),
			"sid":      bundle.Bytes([]byte{0xaa, 0xbb}),
		},
	}
	view := &bundle.ClientView{
		Version: 1, DeviceID: []byte("dev-1"), Bucket: []byte("default"),
		Entries: []bundle.EntryPoint{
			{Ref: []byte("e1/reality"), Node: []byte("e1"), Bucket: []byte("default"), Address: []byte{198, 51, 100, 1}, Port: 443, Transport: reality},
			{Ref: []byte("x1/reality"), Node: []byte("x1"), Bucket: []byte("default"), Address: []byte{198, 51, 100, 2}, Port: 443, Transport: reality},
		},
		Nodes: []bundle.LogicalNode{
			{Ref: []byte("e1"), Overlay: []byte{100, 64, 0, 1}},
			{Ref: []byte("x1"), Overlay: []byte{100, 64, 0, 2}, Caps: 4},
		},
		Paths: []bundle.CandidatePath{
			{ID: []byte("chain1"), Entry: []byte("e1"), Exit: []byte("x1"), Hops: [][]byte{[]byte("x1")},
				Estimate: &bundle.Estimate{RTTp50: 70, NotAfter: uint64(5000) << 16}},
		},
		Tactics:   bundle.Tactics{SoftExpiryMs: 3600000, Switching: bundle.Switching{MaxHops: 3}},
		ProbeSink: &bundle.ProbeSink{Port: 8080},
	}
	creds := &bundle.DeviceCreds{Version: 1, DeviceID: []byte("dev-1"), Creds: []bundle.NodeCred{
		{Target: []byte("e1/reality"), Secret: bytes.Repeat([]byte{0x11}, 16)},
		{Target: []byte("x1/reality"), Secret: bytes.Repeat([]byte{0x22}, 16)},
	}}
	return view, creds
}

func TestFromBundleChains(t *testing.T) {
	view, creds := chainView()
	cfg, err := FromBundle(view, creds, uint64(2000)<<16)
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Paths) != 2 {
		t.Fatalf("paths = %+v", cfg.Paths)
	}
	ch, direct := cfg.Paths[0], cfg.Paths[1]
	if ch.ID != "e1/reality@chain1" || ch.Entry != "e1" || ch.Exit != "x1" || ch.Probe != "100.64.0.2:8080" || ch.PriorMS != 70 {
		t.Fatalf("chain path = %+v", ch)
	}
	if direct.Exit != "" || direct.Probe != "100.64.0.2:8080" {
		t.Fatalf("single-hop path on the exit = %+v", direct)
	}
	cands := cfg.Candidates()
	if got := cands[0].Spec.Hops; len(got) != 2 || got[0] != (path.Hop{Node: "e1", Transport: TrRealityVision}) || got[1] != (path.Hop{Node: "x1"}) {
		t.Fatalf("chain hops = %+v", got)
	}
	if len(cands[1].Spec.Hops) != 1 {
		t.Fatalf("single-hop hops = %+v", cands[1].Spec.Hops)
	}
	if cfg.ProbeTargetOf(ch.ID) != "100.64.0.2:8080" || cfg.ProbeTargetOf("nope") != cfg.Probe.Target {
		t.Fatal("ProbeTargetOf")
	}
	hops, err := cfg.Resolve(cands[0].Spec)
	if err != nil || len(hops) != 1 {
		t.Fatalf("a chain resolves to the entry hop only: %d %v", len(hops), err)
	}

	// A transit path (two hops after the entry) is not a usable chain: the
	// entry stays single-hop.
	view.Paths[0].Hops = [][]byte{[]byte("t1"), []byte("x1")}
	if isChain(view.Paths[0]) {
		t.Fatal("transit path taken as a chain")
	}
}

func TestValidateRejectsBadProbe(t *testing.T) {
	view, creds := chainView()
	cfg, err := FromBundle(view, creds, uint64(2000)<<16)
	if err != nil {
		t.Fatal(err)
	}
	cfg.Paths[0].Probe = "no-port"
	if cfg.Validate() == nil {
		t.Fatal("bad probe accepted")
	}
}

// TestProbeOverrideL3Loopback: a loopback ProbeSink.Address is unreachable
// through an L3 tunnel, so awg paths dial the exit's overlay address
// (spec/bundle §4.2.1, issue #22); proxy paths keep the fixed address.
func TestProbeOverrideL3Loopback(t *testing.T) {
	view, _ := chainView()
	view.ProbeSink.Address = []byte{127, 0, 0, 1}
	if got := probeOverride(view, []byte("x1"), false); got != "" {
		t.Fatalf("proxy path override = %q, want none", got)
	}
	if got := probeOverride(view, []byte("x1"), true); got != "100.64.0.2:8080" {
		t.Fatalf("awg path override = %q, want the exit overlay", got)
	}
	view.ProbeSink.Address = []byte{100, 64, 0, 9} // a fixed non-loopback address stays
	if got := probeOverride(view, []byte("x1"), true); got != "" {
		t.Fatalf("awg path override with a fixed address = %q, want none", got)
	}
}

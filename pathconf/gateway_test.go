package pathconf

import (
	"encoding/json"
	"net/netip"
	"testing"

	"meshvpn.local/core/bundle"
	"meshvpn.local/core/path"
)

// gatewayView adds a gateway logical exit (spec/bundle §4.2.3) behind e1
// to chainView: the exit has a socks inbound and a synthetic address.
func gatewayView() (*bundle.ClientView, *bundle.DeviceCreds) {
	view, creds := chainView()
	ext := netip.MustParseAddr("fd12:3456:789a:bcde:f012:3456:789a:bcde")
	view.Nodes = append(view.Nodes, bundle.LogicalNode{
		Ref: []byte("ext1"), Overlay: ext.AsSlice(), Caps: 5,
		Inbounds: []bundle.OverlayInbound{{Ref: []byte("ext1-in"), Port: 1080, Transport: bundle.Transport{Protocol: "socks"}}},
		Provider: []byte("provider-1"), Standing: bundle.StandingReserve,
	})
	view.Paths = append(view.Paths, bundle.CandidatePath{
		ID: []byte("extpath"), Entry: []byte("e1"), Exit: []byte("ext1"), Hops: [][]byte{[]byte("ext1")},
	})
	return view, creds
}

func TestFromBundleGatewayExit(t *testing.T) {
	view, creds := gatewayView()
	cfg, err := FromBundle(view, creds, uint64(2000)<<16)
	if err != nil {
		t.Fatal(err)
	}
	var gw, chain *Entry
	for i := range cfg.Paths {
		switch cfg.Paths[i].ID {
		case "e1/reality@extpath":
			gw = &cfg.Paths[i]
		case "e1/reality@chain1":
			chain = &cfg.Paths[i]
		}
	}
	if chain == nil {
		t.Fatalf("the node-side chain of e1 was lost: %+v", cfg.Paths)
	}
	if gw == nil || gw.Entry != "e1" || gw.Exit != "ext1" || gw.Probe != "[fd12:3456:789a:bcde:f012:3456:789a:bcde]:8080" {
		t.Fatalf("gateway path = %+v", gw)
	}
	var inner map[string]any
	if err := json.Unmarshal(gw.Inner, &inner); err != nil {
		t.Fatal(err)
	}
	if inner["type"] != "socks" || inner["server"] != "fd12:3456:789a:bcde:f012:3456:789a:bcde" || inner["server_port"] != float64(1080) {
		t.Fatalf("inner hop = %v", inner)
	}
	hops, err := cfg.Resolve(path.PathSpec{ID: gw.ID})
	if err != nil || len(hops) != 2 || string(hops[1]) != string(gw.Inner) {
		t.Fatalf("resolve = %d hops, %v", len(hops), err)
	}
	// No penalty (ADR-0032 §10): the gateway path's prior is the entry's.
	var c path.Candidate
	for _, x := range cfg.Candidates() {
		if x.Spec.ID == gw.ID {
			c = x
		}
	}
	if len(c.Spec.Hops) != 2 || c.Spec.Hops[1].Node != "ext1" || c.Prior != 100_000_000 {
		t.Fatalf("candidate = %+v", c)
	}
	bad := *cfg
	bad.Paths = []Entry{*gw}
	bad.Paths[0].Exit = ""
	if bad.Validate() == nil {
		t.Fatal("inner hop without an exit accepted")
	}
}

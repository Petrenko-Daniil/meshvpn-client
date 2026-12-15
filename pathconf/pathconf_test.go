package pathconf

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"meshvpn.local/core/path"
)

func fixtureClient() *FixtureClient {
	var c FixtureClient
	c.Name, c.Server, c.UUID = "lab1", "192.0.2.10", "00000000-0000-4000-8000-000000000000"
	c.Reality.PublicKey, c.Reality.ShortID, c.Reality.ServerName = "fake-public-key", "ab", "camouflage.example"
	c.Ports.RealityVision, c.Ports.XHTTP, c.Ports.Hysteria2, c.Ports.Sink = 18443, 18444, 18445, 18480
	c.XHTTPPath = "/x"
	c.Hysteria2.Password, c.Hysteria2.ServerName = "fake", "hy2.example"
	c.Hysteria2.Certificate = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"
	return &c
}

func TestFromFixturePathsPerTransportAndSNI(t *testing.T) {
	f, err := FromFixture(fixtureClient(), FixtureOptions{
		SNIs:       []string{"a.example", "b.example"},
		Transports: []string{TrRealityVision, TrXHTTPStream, TrXHTTPPacket, TrHysteria2},
	})
	if err != nil {
		t.Fatal(err)
	}
	var ids []string
	for _, p := range f.Paths {
		ids = append(ids, string(p.ID))
	}
	want := "reality-vision.sni0 reality-vision.sni1 xhttp-stream-up.sni0 xhttp-stream-up.sni1 xhttp-packet-up.sni0 xhttp-packet-up.sni1 hysteria2"
	if got := strings.Join(ids, " "); got != want {
		t.Fatalf("ids = %s\nwant %s", got, want)
	}
	if !f.Paths[6].UDP || f.Paths[0].UDP {
		t.Error("only hysteria2 carries UDP")
	}
	var ob map[string]any
	if err := json.Unmarshal(f.Paths[1].Outbound, &ob); err != nil {
		t.Fatal(err)
	}
	if sni := ob["tls"].(map[string]any)["server_name"]; sni != "b.example" {
		t.Errorf("sni1 server_name = %v", sni)
	}
	if f.Paths[0].PriorMS >= f.Paths[1].PriorMS || f.Paths[1].PriorMS >= f.Paths[6].PriorMS {
		t.Errorf("priors not in preference order: %d %d %d", f.Paths[0].PriorMS, f.Paths[1].PriorMS, f.Paths[6].PriorMS)
	}
	if f.Probe.Target != "127.0.0.1:18480" {
		t.Errorf("probe target %s", f.Probe.Target)
	}
}

func TestRoundTripAndResolve(t *testing.T) {
	f, err := FromFixture(fixtureClient(), FixtureOptions{Servers: []string{"192.0.2.10", "2001:db8::10"}})
	if err != nil {
		t.Fatal(err)
	}
	if len(f.Paths) != 8 || f.Paths[4].ID != "reality-vision.addr1" || f.Paths[2].ID != "xhttp-stream-up.addr0" {
		t.Fatalf("paths: %+v", f.Paths)
	}
	b, _ := json.Marshal(f)
	name := filepath.Join(t.TempDir(), "paths.json")
	if err := os.WriteFile(name, b, 0o600); err != nil {
		t.Fatal(err)
	}
	g, err := Load(name)
	if err != nil {
		t.Fatal(err)
	}
	cs := g.Candidates()
	if len(cs) != 8 || cs[0].Spec.Hops[0].Node != "lab1" || cs[0].Prior <= 0 {
		t.Fatalf("candidates: %+v", cs)
	}
	hops, err := g.Resolve(cs[3].Spec)
	if err != nil || len(hops) != 1 {
		t.Fatalf("resolve: %v %v", hops, err)
	}
	if _, err := g.Resolve(cs[0].Spec); err != nil {
		t.Fatal(err)
	}
	cs[0].Spec.ID = "nope"
	if _, err := g.Resolve(cs[0].Spec); err == nil {
		t.Error("unknown path resolved")
	}
}

func TestValidate(t *testing.T) {
	ok := Entry{ID: "a", Entry: "n", Outbound: json.RawMessage(`{}`)}
	for name, f := range map[string]File{
		"version":  {Version: 1, Paths: []Entry{ok}},
		"empty":    {},
		"dup":      {Paths: []Entry{ok, ok}},
		"entry":    {Paths: []Entry{{ID: "a", Outbound: json.RawMessage(`{}`)}}},
		"outbound": {Paths: []Entry{{ID: "a", Entry: "n", Outbound: json.RawMessage(`[]`)}}},
	} {
		if err := f.Validate(); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
}

func TestFirstBackupDiffersInProtocol(t *testing.T) {
	f, err := FromFixture(fixtureClient(), FixtureOptions{SNIs: []string{"a.example", "b.example"}})
	if err != nil {
		t.Fatal(err)
	}
	prior := map[string]int{}
	for _, p := range f.Paths {
		prior[string(p.ID)] = p.PriorMS
	}
	if prior["reality-vision.sni0"] >= prior["hysteria2"] || prior["hysteria2"] >= prior["reality-vision.sni1"] {
		t.Errorf("priors %v: want sni0 < hysteria2 < sni1", prior)
	}
}

func TestValidateTransportProfiles(t *testing.T) {
	f, err := FromFixture(fixtureClient(), FixtureOptions{})
	if err != nil {
		t.Fatal(err)
	}
	byID := map[string]Entry{}
	for _, p := range f.Paths {
		byID[string(p.ID)] = p
	}
	for _, id := range []string{"xhttp-stream-up", "xhttp-packet-up"} {
		var ob struct {
			Transport struct{ Type, Mode, Path string } `json:"transport"`
		}
		if err := json.Unmarshal(byID[id].Outbound, &ob); err != nil {
			t.Fatal(err)
		}
		if ob.Transport.Type != "xhttp" || "xhttp-"+ob.Transport.Mode != id || ob.Transport.Path != "/x" {
			t.Errorf("%s: transport %+v", id, ob.Transport)
		}
	}
	vision, stream, hy2 := byID["reality-vision"].Outbound, byID["xhttp-stream-up"].Outbound, byID["hysteria2"].Outbound
	for name, c := range map[string]struct {
		tr string
		ob json.RawMessage
	}{
		"vision as xhttp":        {TrXHTTPStream, vision},
		"stream-up as packet-up": {TrXHTTPPacket, stream},
		"xhttp as vision":        {TrRealityVision, stream},
		"hy2 as vision":          {TrRealityVision, hy2},
		"vision as hy2":          {TrHysteria2, vision},
		"xhttp without path":     {TrXHTTPStream, json.RawMessage(`{"type":"vless","transport":{"type":"xhttp","mode":"stream-up"}}`)},
		"xhttp with vision flow": {TrXHTTPStream, json.RawMessage(`{"type":"vless","flow":"xtls-rprx-vision","transport":{"type":"xhttp","mode":"stream-up","path":"/x"}}`)},
	} {
		g := File{Paths: []Entry{{ID: "a", Entry: "n", Transport: c.tr, Outbound: c.ob}}}
		if err := g.Validate(); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
	g := File{Paths: []Entry{{ID: "a", Entry: "n", Transport: "custom", Outbound: json.RawMessage(`{"type":"socks"}`)}}}
	if err := g.Validate(); err != nil {
		t.Errorf("unknown profile ids are not checked: %v", err)
	}
}

func TestCandidatesCarryFailureDomains(t *testing.T) {
	f, err := FromFixture(fixtureClient(), FixtureOptions{
		SNIs:       []string{"a.example", "b.example"},
		Transports: []string{TrRealityVision, TrXHTTPStream, TrHysteria2},
	})
	if err != nil {
		t.Fatal(err)
	}
	spec := map[string]path.PathSpec{}
	for _, c := range f.Candidates() {
		spec[string(c.Spec.ID)] = c.Spec
	}
	d := spec["reality-vision.sni0"].Domain
	if d != (path.Domain{Endpoint: "192.0.2.10", L4: path.NetTCP, Family: "reality", SNI: "a.example"}) {
		t.Fatalf("reality domain %+v", d)
	}
	if d := spec["xhttp-stream-up.sni0"].Domain; d.Family != "xhttp" || d.L4 != path.NetTCP {
		t.Fatalf("xhttp domain %+v", d)
	}
	if d := spec["hysteria2"].Domain; d.Family != "hysteria2" || d.L4 != path.NetUDP || d.SNI != "hy2.example" {
		t.Fatalf("hysteria2 domain %+v", d)
	}
	// Lab freeze-tcp: the SNI sibling shares endpoint, L4 and family with
	// sni0; hysteria2 only the endpoint, so the kernel prefers it as backup.
	sni0 := spec["reality-vision.sni0"]
	for id, want := range map[string]int{"reality-vision.sni1": 3, "xhttp-stream-up.sni0": 3, "hysteria2": 1} {
		if got := path.SharedDomains(sni0, spec[id]); got != want {
			t.Errorf("shared(sni0, %s) = %d; want %d", id, got, want)
		}
	}
	if d := DomainOf(json.RawMessage(`not json`)); d != (path.Domain{}) {
		t.Errorf("bad outbound: %+v", d)
	}
}

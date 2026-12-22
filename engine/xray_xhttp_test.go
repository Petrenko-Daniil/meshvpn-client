//go:build linux && with_utls && with_xhttp

package engine_test

// XHTTP conformance against a real Xray (see xray_test.go): one
// VLESS+XHTTP+Reality inbound in mode auto, and the client's two modes,
// stream-up and packet-up, as paths built by client/pathconf exactly as
// they are written to a paths file. Needs the sing-box-lx base with the
// with_xhttp tag.

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"meshvpn.local/client/pathconf"
	"meshvpn.local/core/path"
)

// xhttpHops builds the hop JSON of both XHTTP modes through pathconf.
func xhttpHops(t *testing.T, uuid, sni, pub, xpath string, port int) map[path.PathID]string {
	t.Helper()
	var c pathconf.FixtureClient
	c.Name, c.Server, c.UUID = "xray", "127.0.0.1", uuid
	c.Reality.PublicKey, c.Reality.ServerName = pub, sni
	c.Ports.XHTTP = port
	c.XHTTPPath = xpath
	f, err := pathconf.FromFixture(&c, pathconf.FixtureOptions{
		Transports: []string{pathconf.TrXHTTPStream, pathconf.TrXHTTPPacket},
	})
	if err != nil {
		t.Fatal(err)
	}
	b, err := json.Marshal(f)
	if err != nil {
		t.Fatal(err)
	}
	var back pathconf.File // round trip: the hops are what a paths file holds
	if err := json.Unmarshal(b, &back); err != nil {
		t.Fatal(err)
	}
	if err := back.Validate(); err != nil {
		t.Fatal(err)
	}
	hops := map[path.PathID]string{}
	for _, p := range back.Paths {
		hops[p.ID] = string(p.Outbound)
	}
	if len(hops) != 2 {
		t.Fatalf("hops: %v", hops)
	}
	return hops
}

func TestXrayXHTTPPaths(t *testing.T) {
	bin := xrayBinary(t)
	const sni, uuid, xpath = "reality.test", "4b1c7e2a-8d3f-4a6b-9c5e-1f2a3b4c5d6e", "/xh"
	target := tlsTargetServer(t, sni)
	port := freePort(t)
	pub := startXray(t, bin, uuid, sni, target, []xrayInbound{{port: port, xhttpPath: xpath}})
	const stream, packet = path.PathID(pathconf.TrXHTTPStream), path.PathID(pathconf.TrXHTTPPacket)
	b := newBenchWith(t, xhttpHops(t, uuid, sni, pub, xpath, port), stream, packet, "X")
	b.hops["X"].blackhole.Store(true)

	sc, sid := b.dial()
	if got := b.opened(sid).Path; got != stream {
		t.Errorf("conn on %s, want %s", got, stream)
	}
	b.dec.set(path.Decision{Path: packet})
	pc, pid := b.dial()
	if got := b.opened(pid).Path; got != packet {
		t.Errorf("conn on %s, want %s", got, packet)
	}
	// Several round trips: packet-up sends every upstream chunk as its own
	// POST, so a single ping proves less than a short exchange.
	for i := 0; i < 5; i++ {
		if err := roundTrip(sc); err != nil {
			t.Fatalf("stream-up round trip %d: %v", i, err)
		}
		if err := roundTrip(pc); err != nil {
			t.Fatalf("packet-up round trip %d: %v", i, err)
		}
	}

	ctx := context.Background()
	for _, id := range []path.PathID{stream, packet} {
		deep, err := b.eng.Probe(ctx, id, path.ProbeSpec{Kind: path.ProbeDeep, Timeout: 5 * time.Second, DeepBytes: 131072, NewHandshake: true})
		if err != nil {
			t.Fatal(err)
		}
		r := b.waitEvent("deep probe "+string(id), func(ev path.Event) bool {
			return ev.ProbeResult != nil && ev.ProbeResult.Probe == deep
		}).ProbeResult
		if !r.OK || r.Bytes < 131072 {
			t.Errorf("deep probe over %s: %+v", id, *r)
		}
	}

	if err := b.eng.ClosePath(stream, path.ReasonStall); err != nil {
		t.Fatal(err)
	}
	t.Logf("app side ended %v after ClosePath(%s)", waitClosed(t, sc, time.Second), stream)
	if err := roundTrip(pc); err != nil {
		t.Errorf("conn on %s broken: %v", packet, err)
	}

	b.dec.set(path.Decision{Path: "X", Backup: packet, HedgeDelay: 150 * time.Millisecond})
	start := time.Now()
	_, hid := b.dial()
	if op := b.opened(hid); op.Path != packet || !op.Hedged {
		t.Errorf("hedged ConnOpened = %+v", *op)
	}
	if took := time.Since(start); took > 2*time.Second {
		t.Errorf("hedged dial over XHTTP took %v", took)
	}
	b.waitEvent("SocketInfo("+string(packet)+")", func(ev path.Event) bool {
		return ev.SocketInfo != nil && ev.SocketInfo.Path == packet
	})
}

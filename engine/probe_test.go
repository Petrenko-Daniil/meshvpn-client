package engine_test

import (
	"context"
	"testing"
	"time"

	"meshvpn.local/core/path"
)

// Conformance tests for probes with NewHandshake=false (contract C10):
// they ride the path's kept probe connection, open one only while
// the path carries connections, and answer CauseNoConn otherwise. A probe
// connection is kept only while the path carries connections.

func (b *bench) probeWait(id path.PathID, spec path.ProbeSpec) *path.ProbeResult {
	b.t.Helper()
	b.seq++
	spec.ID = 9000 + b.seq
	if spec.Timeout == 0 {
		spec.Timeout = 2 * time.Second
	}
	if spec.Kind == path.ProbeDeep && spec.DeepBytes == 0 {
		spec.DeepBytes = 64 << 10
	}
	if _, err := b.eng.Probe(context.Background(), id, spec); err != nil {
		b.t.Fatal(err)
	}
	return b.waitEvent("ProbeResult", func(ev path.Event) bool {
		return ev.ProbeResult != nil && ev.ProbeResult.Probe == spec.ID
	}).ProbeResult
}

func TestProbeWithoutHandshakeNeedsAnOpenConnection(t *testing.T) {
	b := newBench(t, "A")
	r := b.probeWait("A", path.ProbeSpec{Kind: path.ProbeLight})
	if r.OK || r.Cause != path.CauseNoConn {
		t.Fatalf("probe without a handshake on an idle path: %+v, want %s", *r, path.CauseNoConn)
	}
	if n := b.hops["A"].accepted.Load(); n != 0 {
		t.Fatalf("the probe opened %d connections to the entry, want none", n)
	}
	// A probe with a handshake on an idle path keeps nothing.
	if r := b.probeWait("A", path.ProbeSpec{Kind: path.ProbeLight, NewHandshake: true}); !r.OK {
		t.Fatalf("probe with a handshake: %+v", *r)
	}
	if r := b.probeWait("A", path.ProbeSpec{Kind: path.ProbeLight}); r.Cause != path.CauseNoConn {
		t.Fatalf("probe without a handshake after one with on an idle path: %+v, want %s", *r, path.CauseNoConn)
	}
}

func TestProbeWithoutHandshakeRidesKeptConnection(t *testing.T) {
	b := newBench(t, "A")
	b.dial()
	if r := b.probeWait("A", path.ProbeSpec{Kind: path.ProbeLight, NewHandshake: true}); !r.OK {
		t.Fatalf("probe with a handshake: %+v", *r)
	}
	opened := b.hops["A"].accepted.Load()
	for _, kind := range []path.ProbeKind{path.ProbeLight, path.ProbeDeep, path.ProbeLight} {
		if r := b.probeWait("A", path.ProbeSpec{Kind: kind}); !r.OK || r.RTT <= 0 {
			t.Fatalf("probe (kind %d) over the kept connection: %+v", kind, *r)
		}
	}
	if n := b.hops["A"].accepted.Load(); n != opened {
		t.Fatalf("probes without a handshake opened %d new connections to the entry, want 0", n-opened)
	}
	// A probe with a handshake always opens a new connection.
	if r := b.probeWait("A", path.ProbeSpec{Kind: path.ProbeLight, NewHandshake: true}); !r.OK {
		t.Fatalf("probe with a handshake: %+v", *r)
	}
	if n := b.hops["A"].accepted.Load(); n != opened+1 {
		t.Fatalf("probe with a handshake: %d new connections, want 1", n-opened)
	}
}

func TestProbeWithoutHandshakeOpensOneConnectionWhilePathCarries(t *testing.T) {
	b := newBench(t, "A")
	b.dial()
	before := b.hops["A"].accepted.Load()
	for range 3 {
		if r := b.probeWait("A", path.ProbeSpec{Kind: path.ProbeLight}); !r.OK {
			t.Fatalf("probe on a path carrying a connection: %+v", *r)
		}
	}
	if n := b.hops["A"].accepted.Load() - before; n != 1 {
		t.Fatalf("three probes opened %d connections, want 1 kept for all", n)
	}
}

// The lab sni-block: new handshakes are dropped, established flows live.
// A probe over the kept connection passes, one with a handshake fails.
func TestKeptProbeConnectionSurvivesHandshakeBlock(t *testing.T) {
	b := newBench(t, "A")
	b.dial()
	if r := b.probeWait("A", path.ProbeSpec{Kind: path.ProbeLight, NewHandshake: true}); !r.OK {
		t.Fatalf("probe with a handshake: %+v", *r)
	}
	b.hops["A"].blackhole.Store(true) // new connections hang from now on
	if r := b.probeWait("A", path.ProbeSpec{Kind: path.ProbeDeep}); !r.OK {
		t.Fatalf("probe over the kept connection behind a handshake block: %+v", *r)
	}
	if r := b.probeWait("A", path.ProbeSpec{Kind: path.ProbeLight, NewHandshake: true, Timeout: 300 * time.Millisecond}); r.OK {
		t.Fatalf("probe with a handshake behind a handshake block passed: %+v", *r)
	}
}

// The probe target closed the idle kept connection: the probe is retried
// on a new connection (the path carries one), not reported as a failure.
func TestStaleKeptProbeConnectionIsReplaced(t *testing.T) {
	b := newBench(t, "A")
	b.dial()
	if r := b.probeWait("A", path.ProbeSpec{Kind: path.ProbeLight, NewHandshake: true}); !r.OK {
		t.Fatalf("probe with a handshake: %+v", *r)
	}
	before := b.hops["A"].accepted.Load()
	b.probeSrv.CloseClientConnections()
	time.Sleep(100 * time.Millisecond) // let the hop pass the close on
	if r := b.probeWait("A", path.ProbeSpec{Kind: path.ProbeLight}); !r.OK {
		t.Fatalf("probe after the target closed the kept connection: %+v", *r)
	}
	if n := b.hops["A"].accepted.Load() - before; n != 1 {
		t.Fatalf("%d new connections, want 1 replacing the stale one", n)
	}
}

func TestClosePathClosesKeptProbeConnection(t *testing.T) {
	b := newBench(t, "A")
	b.dial()
	if r := b.probeWait("A", path.ProbeSpec{Kind: path.ProbeLight, NewHandshake: true}); !r.OK {
		t.Fatalf("probe with a handshake: %+v", *r)
	}
	if err := b.eng.ClosePath("A", path.ReasonProbeFailed); err != nil {
		t.Fatal(err)
	}
	b.dial()
	before := b.hops["A"].accepted.Load()
	if r := b.probeWait("A", path.ProbeSpec{Kind: path.ProbeLight}); !r.OK {
		t.Fatalf("probe without a handshake after ClosePath: %+v", *r)
	}
	if n := b.hops["A"].accepted.Load() - before; n != 1 {
		t.Fatalf("%d new connections after ClosePath, want 1 (the kept one was closed)", n)
	}
}

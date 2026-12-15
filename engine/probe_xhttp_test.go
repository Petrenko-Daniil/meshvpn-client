//go:build linux && with_utls && with_xhttp

package engine_test

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"meshvpn.local/core/path"
)

// countingTCPProxy forwards TCP connections to targetPort while counting every
// accepted TCP connection (i.e. every new TLS/outer handshake to the entry).
type countingTCPProxy struct {
	ln         net.Listener
	target     string
	handshakes atomic.Int64
	mu         sync.Mutex
	conns      map[net.Conn]struct{}
	wg         sync.WaitGroup
}

func newCountingTCPProxy(t *testing.T, targetPort int) *countingTCPProxy {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p := &countingTCPProxy{
		ln:     ln,
		target: fmt.Sprintf("127.0.0.1:%d", targetPort),
		conns:  map[net.Conn]struct{}{},
	}
	p.wg.Add(1)
	go p.serve()
	t.Cleanup(p.close)
	return p
}

func (p *countingTCPProxy) port() int { return p.ln.Addr().(*net.TCPAddr).Port }

func (p *countingTCPProxy) track(c net.Conn, add bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if add {
		p.conns[c] = struct{}{}
	} else {
		delete(p.conns, c)
	}
}

func (p *countingTCPProxy) close() {
	_ = p.ln.Close()
	p.mu.Lock()
	for c := range p.conns {
		_ = c.Close()
	}
	p.mu.Unlock()
	p.wg.Wait()
}

func (p *countingTCPProxy) serve() {
	defer p.wg.Done()
	for {
		c, err := p.ln.Accept()
		if err != nil {
			return
		}
		p.handshakes.Add(1)
		p.track(c, true)
		p.wg.Add(1)
		go func() {
			defer p.wg.Done()
			defer p.track(c, false)
			defer func() { _ = c.Close() }()
			up, err := net.DialTimeout("tcp", p.target, 2*time.Second)
			if err != nil {
				return
			}
			p.track(up, true)
			defer p.track(up, false)
			defer func() { _ = up.Close() }()
			go func() { _, _ = io.Copy(up, c); _ = up.Close() }()
			_, _ = io.Copy(c, up)
		}()
	}
}

func TestXHTTPProbeWithoutHandshakeReusesEntryConn(t *testing.T) {
	srv := startXHTTPServer(t, false)
	for _, mode := range xsModes {
		t.Run(mode, func(t *testing.T) {
			proxy := newCountingTCPProxy(t, srv.port)
			rawHop, err := json.Marshal(map[string]any{
				"type": "vless", "tag": "x", "server": "127.0.0.1", "server_port": proxy.port(), "uuid": xsUUID,
				"tls": map[string]any{
					"enabled": true, "server_name": xsSNI,
					"certificate": pemLines(srv.cert),
				},
				"transport": map[string]any{
					"type": "xhttp", "path": xsPath, "mode": mode, "x_padding_bytes": "100-1000",
					"xmux": map[string]any{"max_connections": "1"},
				},
			})
			if err != nil {
				t.Fatal(err)
			}
			const pid = path.PathID("A")
			b := newBenchWith(t, map[path.PathID]string{pid: string(rawHop)}, pid)

			// First application connection establishes the single entry handshake.
			c1, _ := b.dial()
			if got := proxy.handshakes.Load(); got != 1 {
				t.Fatalf("after first dial: %d entry handshakes, want 1", got)
			}

			// Both light and deep probes with NewHandshake=false must ride the
			// existing entry connection without opening any extra handshake.
			if r := b.probeWait(pid, path.ProbeSpec{Kind: path.ProbeLight}); !r.OK {
				t.Fatalf("light probe without handshake: %+v", *r)
			}
			if r := b.probeWait(pid, path.ProbeSpec{Kind: path.ProbeDeep, DeepBytes: 65536}); !r.OK || r.Bytes < 65536 {
				t.Fatalf("deep probe without handshake: %+v", *r)
			}
			if got := proxy.handshakes.Load(); got != 1 {
				t.Fatalf("after NewHandshake=false probes: %d entry handshakes, want 1", got)
			}

			// Open a second app stream, then close the first normally: the shared
			// outer connection must stay intact for c2 and further probes.
			c2, _ := b.dial()
			if err := c1.Close(); err != nil {
				t.Fatal(err)
			}
			if err := roundTrip(c2); err != nil {
				t.Fatalf("second stream broken after normal close of first: %v", err)
			}
			if r := b.probeWait(pid, path.ProbeSpec{Kind: path.ProbeLight}); !r.OK {
				t.Fatalf("probe after normal close of first stream: %+v", *r)
			}
			if got := proxy.handshakes.Load(); got != 1 {
				t.Fatalf("after second stream + normal close: %d entry handshakes, want 1", got)
			}

			// Even if the probe target closes the idle HTTP keep-alive socket,
			// re-establishing the probe stream over the multiplexing entry
			// connection still incurs zero extra entry handshakes.
			b.probeSrv.CloseClientConnections()
			time.Sleep(100 * time.Millisecond)
			if r := b.probeWait(pid, path.ProbeSpec{Kind: path.ProbeLight}); !r.OK {
				t.Fatalf("probe after probe target closed keep-alive: %+v", *r)
			}
			if got := proxy.handshakes.Load(); got != 1 {
				t.Fatalf("after stale probeConn replacement: %d entry handshakes, want 1", got)
			}

			// Forced close (ClosePath) must still tear down the connection.
			if err := b.eng.ClosePath(pid, path.ReasonStall); err != nil {
				t.Fatal(err)
			}
			waitClosed(t, c2, time.Second)
		})
	}
}

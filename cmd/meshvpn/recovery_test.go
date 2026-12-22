package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"meshvpn.local/client/agent"
	"meshvpn.local/client/engine"
	"meshvpn.local/client/enroll"
	"meshvpn.local/client/pathconf"
	"meshvpn.local/core/path"
)

// recoverySocksHop is a loopback-only SOCKS5 server (no auth, CONNECT) that
// tracks active connections and can be killed (closing active connections and
// resetting new ones while keeping the port reserved against ephemeral reuse)
// and restarted cleanly.
type recoverySocksHop struct {
	addr     string
	accepted atomic.Int64

	mu     sync.Mutex
	ln     net.Listener
	conns  map[net.Conn]struct{}
	killed bool
	closed bool
	wg     sync.WaitGroup
}

func newRecoverySocksHop(t *testing.T) *recoverySocksHop {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	h := &recoverySocksHop{
		addr:  ln.Addr().String(),
		ln:    ln,
		conns: map[net.Conn]struct{}{},
	}
	h.startAcceptLocked(ln)
	t.Cleanup(h.shutdown)
	return h
}

func resetTCP(c net.Conn) {
	if tc, ok := c.(*net.TCPConn); ok {
		_ = tc.SetLinger(0)
	}
	_ = c.Close()
}

func (h *recoverySocksHop) port() int {
	_, p, _ := net.SplitHostPort(h.addr)
	n, _ := strconv.Atoi(p)
	return n
}

func (h *recoverySocksHop) startAcceptLocked(ln net.Listener) {
	h.wg.Add(1)
	go func() {
		defer h.wg.Done()
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			h.mu.Lock()
			if h.closed || h.killed {
				closed := h.closed
				h.mu.Unlock()
				resetTCP(c)
				if closed {
					return
				}
				continue
			}
			h.accepted.Add(1)
			h.conns[c] = struct{}{}
			h.mu.Unlock()
			h.wg.Add(1)
			go func() {
				defer h.wg.Done()
				defer func() {
					h.mu.Lock()
					delete(h.conns, c)
					h.mu.Unlock()
					_ = c.Close()
				}()
				h.handle(c)
			}()
		}
	}()
}

func (h *recoverySocksHop) handle(c net.Conn) {
	buf := make([]byte, 262)
	if _, err := io.ReadFull(c, buf[:2]); err != nil {
		return
	}
	if _, err := io.ReadFull(c, buf[:buf[1]]); err != nil {
		return
	}
	if _, err := c.Write([]byte{5, 0}); err != nil {
		return
	}
	if _, err := io.ReadFull(c, buf[:4]); err != nil {
		return
	}
	var host string
	switch buf[3] {
	case 1:
		if _, err := io.ReadFull(c, buf[:4]); err != nil {
			return
		}
		host = net.IP(buf[:4]).String()
	case 3:
		if _, err := io.ReadFull(c, buf[:1]); err != nil {
			return
		}
		if _, err := io.ReadFull(c, buf[:int(buf[0])]); err != nil {
			return
		}
		host = string(buf[:int(buf[0])])
	default:
		return
	}
	if _, err := io.ReadFull(c, buf[:2]); err != nil {
		return
	}
	port := binary.BigEndian.Uint16(buf[:2])
	up, err := net.DialTimeout("tcp", net.JoinHostPort(host, strconv.Itoa(int(port))), 2*time.Second)
	if err != nil {
		_, _ = c.Write([]byte{5, 5, 0, 1, 0, 0, 0, 0, 0, 0})
		return
	}
	defer func() { _ = up.Close() }()
	h.mu.Lock()
	if h.closed || h.killed {
		h.mu.Unlock()
		return
	}
	h.conns[up] = struct{}{}
	h.mu.Unlock()
	defer func() {
		h.mu.Lock()
		delete(h.conns, up)
		h.mu.Unlock()
	}()
	if _, err := c.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0}); err != nil {
		return
	}
	done := make(chan struct{})
	go func() {
		_, _ = io.Copy(up, c)
		_ = up.Close()
		close(done)
	}()
	_, _ = io.Copy(c, up)
	_ = c.Close()
	<-done
}

func (h *recoverySocksHop) kill() {
	h.mu.Lock()
	h.killed = true
	conns := make([]net.Conn, 0, len(h.conns))
	for c := range h.conns {
		conns = append(conns, c)
	}
	h.mu.Unlock()
	for _, c := range conns {
		resetTCP(c)
	}
}

func (h *recoverySocksHop) restart(t *testing.T) {
	t.Helper()
	h.mu.Lock()
	h.killed = false
	h.mu.Unlock()
}

func (h *recoverySocksHop) shutdown() {
	h.mu.Lock()
	h.closed = true
	ln := h.ln
	h.ln = nil
	conns := make([]net.Conn, 0, len(h.conns))
	for c := range h.conns {
		conns = append(conns, c)
	}
	h.mu.Unlock()
	if ln != nil {
		_ = ln.Close()
	}
	for _, c := range conns {
		_ = c.Close()
	}
	h.wg.Wait()
}

func recoveryEchoServer(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	var mu sync.Mutex
	conns := map[net.Conn]struct{}{}
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			conns[c] = struct{}{}
			mu.Unlock()
			wg.Add(1)
			go func() {
				defer wg.Done()
				_, _ = io.Copy(c, c)
				_ = c.Close()
			}()
		}
	}()
	t.Cleanup(func() {
		_ = ln.Close()
		mu.Lock()
		for c := range conns {
			_ = c.Close()
		}
		mu.Unlock()
		wg.Wait()
	})
	return ln.Addr().String()
}

func recoveryProbeServer(t *testing.T) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/generate_204", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("/bytes", func(w http.ResponseWriter, r *http.Request) {
		n, _ := strconv.Atoi(r.URL.Query().Get("n"))
		_, _ = w.Write(bytes.Repeat([]byte{'x'}, n))
	})
	s := httptest.NewServer(mux)
	t.Cleanup(s.Close)
	return s
}

func recoverySocksEntry(id, entryName string, port, priorMS int) pathconf.Entry {
	ob, _ := json.Marshal(map[string]any{
		"type":        "socks",
		"tag":         id,
		"server":      "127.0.0.1",
		"server_port": port,
		"version":     "5",
	})
	return pathconf.Entry{
		ID:        path.PathID(id),
		Entry:     entryName,
		Transport: "socks",
		PriorMS:   priorMS,
		Outbound:  ob,
	}
}

func recoverySocksRoundTrip(proxy, target string) error {
	c, err := net.DialTimeout("tcp", proxy, 2*time.Second)
	if err != nil {
		return err
	}
	defer func() { _ = c.Close() }()
	host, portStr, _ := net.SplitHostPort(target)
	port, _ := strconv.Atoi(portStr)
	ip := net.ParseIP(host).To4()
	req := []byte{5, 1, 0, 5, 1, 0, 1}
	req = append(req, ip...)
	req = binary.BigEndian.AppendUint16(req, uint16(port)) //nolint:gosec // loopback test listener port
	_ = c.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := c.Write(req); err != nil {
		return err
	}
	resp := make([]byte, 12)
	if _, err := io.ReadFull(c, resp); err != nil {
		return err
	}
	if resp[3] != 0 {
		return fmt.Errorf("socks connect failed: %d", resp[3])
	}
	msg := []byte("ping")
	if _, err := c.Write(msg); err != nil {
		return err
	}
	got := make([]byte, len(msg))
	if _, err := io.ReadFull(c, got); err != nil {
		return err
	}
	if !bytes.Equal(got, msg) {
		return fmt.Errorf("echo mismatch: %q", got)
	}
	return nil
}

func fastRecoveryKernelConfig() path.Config {
	kc := path.DefaultConfig()
	kc.TickInterval = 25 * time.Millisecond
	kc.SampleInterval = 50 * time.Millisecond
	kc.DialTimeout = 400 * time.Millisecond
	kc.ProbeTimeout = 400 * time.Millisecond
	kc.ActiveProbeInterval = 100 * time.Millisecond
	kc.ProbeInterval = 80 * time.Millisecond
	kc.FailedBackoffMin = 60 * time.Millisecond
	kc.FailedBackoffMax = 150 * time.Millisecond
	kc.RecoverWindow = 80 * time.Millisecond
	kc.RecoverWindowMax = 200 * time.Millisecond
	kc.ProbeJitter = 0
	kc.NewTLSInterval = 20 * time.Millisecond
	kc.FailAfterDialFailures = 2
	return kc
}

func readStatusJSON(t *testing.T, stateDir string) (statusReport, string) {
	t.Helper()
	var out, errBuf bytes.Buffer
	if code := dispatch([]string{"status", "--json", "--state-dir", stateDir}, &out, &errBuf); code != 0 {
		t.Fatalf("status --json exit=%d stderr=%s", code, errBuf.String())
	}
	var rep statusReport
	if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
		t.Fatalf("decode status json: %v\n%s", err, out.String())
	}
	return rep, out.String()
}

func waitForStatus(t *testing.T, stateDir, what string, ok func(statusReport) bool) (statusReport, string) {
	t.Helper()
	deadline := time.Now().Add(8 * time.Second)
	var last statusReport
	var lastRaw string
	for time.Now().Before(deadline) {
		last, lastRaw = readStatusJSON(t, stateDir)
		if ok(last) {
			return last, lastRaw
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for status %s; last=%s", what, lastRaw)
	return last, lastRaw
}

func startRecoveryHeadless(t *testing.T, stateDir string, cfg *pathconf.File, probeTarget string, seq uint64) (*engine.Engine, *agent.Agent, *liveConfig, *statusWriter) {
	t.Helper()
	kc := fastRecoveryKernelConfig()
	log := quietLog()
	sw := newStatusWriter(stateDir, "proxy", cfg, seq, log)
	a := newAgent(log, cfg, kc, nil, sw)
	sw.setAgent(a)
	live := newLiveConfig(cfg)
	var eng *engine.Engine
	var err error
	for range 3 {
		eng, err = engine.New(engine.Config{
			Listen:         "127.0.0.1:0",
			Decider:        a.Decider(),
			Resolver:       live.resolver(0),
			ProbeTarget:    probeTarget,
			ProbeTargetFor: live.probeTargetFor,
			ProbeLightPath: cfg.Probe.LightPath,
			ProbeDeepPath:  cfg.Probe.DeepPath,
			DialTimeout:    kc.DialTimeout,
			SampleInterval: kc.SampleInterval,
			LogLevel:       "error",
		})
		if err != nil {
			t.Fatal(err)
		}
		err = eng.Start()
		if err == nil {
			break
		}
		_ = eng.Shutdown()
		if !strings.Contains(err.Error(), "address already in use") {
			t.Fatal(err)
		}
	}
	if err != nil {
		t.Fatal(err)
	}
	if err := a.Start(eng); err != nil {
		_ = eng.Shutdown()
		t.Fatal(err)
	}
	sw.refresh()
	t.Cleanup(func() {
		a.Stop()
		_ = eng.Shutdown()
	})
	return eng, a, live, sw
}

// TestRecoveryServerFailoverAndStatus verifies that when the active server dies,
// the headless loopback client fails over to the backup, reports no_path when
// all servers are dead, recovers when a server returns, and reports truthful
// secret-free status via `meshvpn status --json` at every step.
func TestRecoveryServerFailoverAndStatus(t *testing.T) {
	echo := recoveryEchoServer(t)
	probe := recoveryProbeServer(t)
	hopA := newRecoverySocksHop(t)
	hopB := newRecoverySocksHop(t)
	stateDir := t.TempDir()

	cfg := &pathconf.File{
		Version: pathconf.Version,
		Probe: pathconf.Probe{
			Target:    probe.Listener.Addr().String(),
			LightPath: "/generate_204",
			DeepPath:  "/bytes?n=%d",
		},
		Paths: []pathconf.Entry{
			recoverySocksEntry("p-a", "entry-a", hopA.port(), 50),
			recoverySocksEntry("p-b", "entry-b", hopB.port(), 150),
		},
	}

	eng, _, _, _ := startRecoveryHeadless(t, stateDir, cfg, probe.Listener.Addr().String(), 0)

	// 1. Initial connection uses primary entry-a.
	if err := recoverySocksRoundTrip(eng.ProxyAddr(), echo); err != nil {
		t.Fatalf("initial round trip: %v", err)
	}
	rep, raw := waitForStatus(t, stateDir, "connected on entry-a", func(r statusReport) bool {
		return r.Running && r.State == statusConnected && r.Server == "entry-a" && r.PathID == "p-a"
	})
	if strings.Contains(raw, "127.0.0.1") || strings.Contains(raw, strconv.Itoa(hopA.port())) {
		t.Fatalf("status leaked loopback address: %s", raw)
	}
	if rep.Transport != "socks" {
		t.Fatalf("unexpected transport: %+v", rep)
	}

	// 2. Kill active server entry-a; client must fail over automatically to entry-b.
	hopA.kill()
	deadline := time.Now().Add(8 * time.Second)
	var failedOver bool
	for time.Now().Before(deadline) {
		if err := recoverySocksRoundTrip(eng.ProxyAddr(), echo); err == nil && hopB.accepted.Load() > 0 {
			failedOver = true
			break
		}
		time.Sleep(30 * time.Millisecond)
	}
	if !failedOver {
		t.Fatal("client did not fail over to entry-b after entry-a died")
	}

	_, raw = waitForStatus(t, stateDir, "connected on entry-b with p-a failure", func(r statusReport) bool {
		return r.Running && r.State == statusConnected && r.Server == "entry-b" && r.PathID == "p-b" && strings.Contains(r.LastError, "p-a")
	})
	if strings.Contains(raw, "127.0.0.1") || strings.Contains(raw, strconv.Itoa(hopA.port())) || strings.Contains(raw, strconv.Itoa(hopB.port())) {
		t.Fatalf("status leaked loopback address after failover: %s", raw)
	}

	// 3. Kill remaining server entry-b; status must truthfully report no_path.
	hopB.kill()
	for i := 0; i < 4; i++ {
		_ = recoverySocksRoundTrip(eng.ProxyAddr(), echo)
		time.Sleep(40 * time.Millisecond)
	}
	waitForStatus(t, stateDir, "no_path when all servers dead", func(r statusReport) bool {
		return r.Running && r.State == statusNoPath
	})

	// 4. Restart entry-b; client must recover by itself and return to connected.
	hopB.restart(t)
	waitForStatus(t, stateDir, "recovered on entry-b", func(r statusReport) bool {
		return r.Running && r.State == statusConnected && r.Server == "entry-b" && r.PathID == "p-b"
	})
	if err := recoverySocksRoundTrip(eng.ProxyAddr(), echo); err != nil {
		t.Fatalf("round trip after entry-b recovery: %v", err)
	}
}

// tcpToggleGate sits on a loopback address in front of target and can be
// stopped (closing active connections and resetting new ones while keeping the
// port reserved against ephemeral reuse) and restarted cleanly.
type tcpToggleGate struct {
	addr   string
	target string

	mu     sync.Mutex
	ln     net.Listener
	conns  map[net.Conn]struct{}
	paused bool
	closed bool
	wg     sync.WaitGroup
}

func newTCPToggleGate(t *testing.T, target string) *tcpToggleGate {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	g := &tcpToggleGate{
		addr:   ln.Addr().String(),
		target: target,
		ln:     ln,
		conns:  map[net.Conn]struct{}{},
	}
	g.startLocked(ln)
	t.Cleanup(g.shutdown)
	return g
}

func (g *tcpToggleGate) startLocked(ln net.Listener) {
	g.wg.Add(1)
	go func() {
		defer g.wg.Done()
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			g.mu.Lock()
			if g.closed || g.paused {
				closed := g.closed
				g.mu.Unlock()
				resetTCP(c)
				if closed {
					return
				}
				continue
			}
			g.conns[c] = struct{}{}
			g.mu.Unlock()
			g.wg.Add(1)
			go func() {
				defer g.wg.Done()
				defer func() {
					g.mu.Lock()
					delete(g.conns, c)
					g.mu.Unlock()
					_ = c.Close()
				}()
				up, err := net.DialTimeout("tcp", g.target, 2*time.Second)
				if err != nil {
					return
				}
				defer func() { _ = up.Close() }()
				done := make(chan struct{})
				go func() {
					_, _ = io.Copy(up, c)
					_ = up.Close()
					close(done)
				}()
				_, _ = io.Copy(c, up)
				_ = c.Close()
				<-done
			}()
		}
	}()
}

func (g *tcpToggleGate) stop() {
	g.mu.Lock()
	g.paused = true
	conns := make([]net.Conn, 0, len(g.conns))
	for c := range g.conns {
		conns = append(conns, c)
	}
	g.mu.Unlock()
	for _, c := range conns {
		resetTCP(c)
	}
}

func (g *tcpToggleGate) start(t *testing.T) {
	t.Helper()
	g.mu.Lock()
	g.paused = false
	g.mu.Unlock()
}

func (g *tcpToggleGate) shutdown() {
	g.mu.Lock()
	g.closed = true
	ln := g.ln
	g.ln = nil
	conns := make([]net.Conn, 0, len(g.conns))
	for c := range g.conns {
		conns = append(conns, c)
	}
	g.mu.Unlock()
	if ln != nil {
		_ = ln.Close()
	}
	for _, c := range conns {
		_ = c.Close()
	}
	g.wg.Wait()
}

// TestRecoveryAuthorityUnavailableThenAvailable verifies that an enrolled
// headless client starts offline from its active bundle when the authority is
// unavailable, stays connected while update attempts fail and back off, then
// automatically applies a newer bundle in place once the authority returns and
// reports the updated state truthfully in `status --json`.
func TestRecoveryAuthorityUnavailableThenAvailable(t *testing.T) {
	f := newCLITestFixture(t)
	stateDir := filepath.Join(t.TempDir(), "state")
	var out, errBuf bytes.Buffer
	if code := dispatch([]string{"keygen", "--state-dir", stateDir}, &out, &errBuf); code != 0 {
		t.Fatalf("keygen: %s", errBuf.String())
	}
	key, err := enroll.LoadKey(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	_, tok := f.token(t)
	srv, authCfg, setBundle := startCLITLSAuthority(t, f, tok, key.Public)
	gate := newTCPToggleGate(t, srv.Listener.Addr().String())
	authCfg.URL = "https://" + gate.addr
	setBundle(f.makeBundle(t, key.Public, 1, 10, false), 1)

	invRaw, _ := json.Marshal(&enroll.Invite{
		Version:     enroll.InviteVersion,
		NetworkID:   hex.EncodeToString(f.netID[:]),
		DeviceID:    hex.EncodeToString(f.deviceID),
		BundleToken: tok,
		Authorities: []enroll.Authority{authCfg},
	})
	invPath := filepath.Join(t.TempDir(), "invite.json")
	if err := os.WriteFile(invPath, invRaw, 0o600); err != nil {
		t.Fatal(err)
	}
	if code := dispatch([]string{"enroll", invPath, "--state-dir", stateDir}, &out, &errBuf); code != 0 {
		t.Fatalf("enroll: %s", errBuf.String())
	}

	// Authority becomes unavailable before the client starts.
	gate.stop()

	// Offline bundle load must still succeed even past NotAfter.
	st := enroll.NewStore(stateDir).WithClock(func() time.Time { return time.Now().Add(48 * time.Hour) })
	active, err := st.LoadActiveVerified()
	if err != nil {
		t.Fatalf("offline LoadActiveVerified failed: %v", err)
	}
	if !active.SoftExpired || active.Verified.Bundle.Seq != 1 {
		t.Fatalf("unexpected active bundle: seq=%d softExpired=%v", active.Verified.Bundle.Seq, active.SoftExpired)
	}

	echo := recoveryEchoServer(t)
	probe := recoveryProbeServer(t)
	hop1 := newRecoverySocksHop(t)
	hop2 := newRecoverySocksHop(t)

	compile := func(b *enroll.ActiveBundle) (*pathconf.File, error) {
		seq := b.Verified.Bundle.Seq
		hop, entryName := hop1, "entry-1"
		if seq >= 2 {
			hop, entryName = hop2, "entry-2"
		}
		return &pathconf.File{
			Version: pathconf.Version,
			Probe: pathconf.Probe{
				Target:    probe.Listener.Addr().String(),
				LightPath: "/generate_204",
				DeepPath:  "/bytes?n=%d",
			},
			Paths: []pathconf.Entry{
				recoverySocksEntry(fmt.Sprintf("p-seq-%d", seq), entryName, hop.port(), 50),
			},
		}, nil
	}

	cfg, err := compile(active)
	if err != nil {
		t.Fatal(err)
	}
	eng, a, live, sw := startRecoveryHeadless(t, stateDir, cfg, probe.Listener.Addr().String(), active.Verified.Bundle.Seq)
	if err := recoverySocksRoundTrip(eng.ProxyAddr(), echo); err != nil {
		t.Fatalf("offline round trip via hop1: %v", err)
	}
	waitForStatus(t, stateDir, "connected offline on seq 1", func(r statusReport) bool {
		return r.Running && r.State == statusConnected && r.Server == "entry-1" && r.BundleSeq == 1
	})

	applier := &bundleApplier{live: live, agent: a, status: sw, log: quietLog(), compile: compile}
	mgr := enroll.NewManager(stateDir)
	mgr.Client.Timeout = 2 * time.Second
	u := &enroll.Updater{
		Manager: mgr,
		Apply:   applier.apply,
		Applied: active.Verified.Bundle.Seq,
		Log:     quietLog(),
	}

	// Update round while authority is still down fails cleanly; client stays connected on seq 1.
	if err := u.Once(context.Background()); err == nil {
		t.Fatal("expected update to fail while authority is unavailable")
	}
	if err := recoverySocksRoundTrip(eng.ProxyAddr(), echo); err != nil {
		t.Fatalf("round trip while authority unavailable: %v", err)
	}
	rep, raw := readStatusJSON(t, stateDir)
	if !rep.Running || rep.State != statusConnected || rep.Server != "entry-1" || rep.BundleSeq != 1 {
		t.Fatalf("unexpected status while authority down: %s", raw)
	}

	// Authority comes back serving seq=2; updater applies it in place without restart.
	setBundle(f.makeBundle(t, key.Public, 2, 11, false), 2)
	gate.start(t)
	if err := u.Once(context.Background()); err != nil {
		t.Fatalf("update after authority returned: %v", err)
	}
	if u.Applied != 2 {
		t.Fatalf("Applied = %d, want 2", u.Applied)
	}
	waitForStatus(t, stateDir, "updated to seq 2", func(r statusReport) bool {
		return r.Running && r.BundleSeq == 2 && r.Server == "entry-2" && r.PathID == "p-seq-2"
	})
	deadline := time.Now().Add(5 * time.Second)
	var switched bool
	for time.Now().Before(deadline) {
		if err := recoverySocksRoundTrip(eng.ProxyAddr(), echo); err == nil && hop2.accepted.Load() > 0 {
			switched = true
			break
		}
		time.Sleep(30 * time.Millisecond)
	}
	if !switched {
		t.Fatal("traffic did not move to hop2 after seq 2 update")
	}
	waitForStatus(t, stateDir, "connected on seq 2", func(r statusReport) bool {
		return r.Running && r.State == statusConnected && r.BundleSeq == 2 && r.Server == "entry-2"
	})
}

// TestRecoveryCorruptLocalState verifies fail-closed handling and truthful
// `status --json` reporting for corrupt state.json, bundle.cbor, device.key,
// and status.json, plus runtime state corruption resilience.
func TestRecoveryCorruptLocalState(t *testing.T) {
	setupEnrolled := func(t *testing.T) (string, *cliTestFixture, *enroll.DeviceKey, func([]byte, uint64), enroll.Authority) {
		t.Helper()
		f := newCLITestFixture(t)
		dir := filepath.Join(t.TempDir(), "state")
		var out, errBuf bytes.Buffer
		if code := dispatch([]string{"keygen", "--state-dir", dir}, &out, &errBuf); code != 0 {
			t.Fatalf("keygen: %s", errBuf.String())
		}
		key, err := enroll.LoadKey(dir)
		if err != nil {
			t.Fatal(err)
		}
		_, tok := f.token(t)
		_, authCfg, setBundle := startCLITLSAuthority(t, f, tok, key.Public)
		setBundle(f.makeBundle(t, key.Public, 1, 10, false), 1)
		invRaw, _ := json.Marshal(&enroll.Invite{
			Version:     enroll.InviteVersion,
			NetworkID:   hex.EncodeToString(f.netID[:]),
			DeviceID:    hex.EncodeToString(f.deviceID),
			BundleToken: tok,
			Authorities: []enroll.Authority{authCfg},
		})
		invPath := filepath.Join(t.TempDir(), "invite.json")
		if err := os.WriteFile(invPath, invRaw, 0o600); err != nil {
			t.Fatal(err)
		}
		if code := dispatch([]string{"enroll", invPath, "--state-dir", dir}, &out, &errBuf); code != 0 {
			t.Fatalf("enroll: %s", errBuf.String())
		}
		return dir, f, key, setBundle, authCfg
	}

	writeStaleConnected := func(t *testing.T, dir string) {
		t.Helper()
		stale, err := json.Marshal(statusReport{
			State:     statusConnected,
			Mode:      "proxy",
			PID:       999999,
			Running:   false,
			Server:    "old-entry",
			Transport: "socks",
			BundleSeq: 1,
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(statusFilePath(dir), stale, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	t.Run("corrupt_state_json_on_run", func(t *testing.T) {
		dir, _, _, _, _ := setupEnrolled(t)
		writeStaleConnected(t, dir)
		if err := os.WriteFile(enroll.NewStore(dir).StatePath(), []byte("{not json"), 0o600); err != nil {
			t.Fatal(err)
		}
		var out, errBuf bytes.Buffer
		if code := dispatch([]string{"run", "--state-dir", dir, "--listen", "127.0.0.1:0"}, &out, &errBuf); code == 0 {
			t.Fatal("run succeeded with corrupt state.json")
		}
		rep, raw := readStatusJSON(t, dir)
		if rep.Running || rep.State != statusError || !strings.Contains(rep.LastError, "state.json") {
			t.Fatalf("status must truthfully report corrupt state.json error, got %s", raw)
		}
	})

	t.Run("corrupt_state_json_on_up", func(t *testing.T) {
		dir, _, _, _, _ := setupEnrolled(t)
		writeStaleConnected(t, dir)
		if err := os.WriteFile(enroll.NewStore(dir).StatePath(), []byte("{not json"), 0o600); err != nil {
			t.Fatal(err)
		}
		var out, errBuf bytes.Buffer
		if code := dispatch([]string{"up", "--state-dir", dir}, &out, &errBuf); code == 0 {
			t.Fatal("up succeeded with corrupt state.json")
		}
		rep, raw := readStatusJSON(t, dir)
		if rep.Running || rep.State != statusError || rep.Mode != "tun" || !strings.Contains(rep.LastError, "state.json") {
			t.Fatalf("status must truthfully report corrupt state.json error on up, got %s", raw)
		}
	})

	t.Run("corrupt_state_json_missing_bundle_on_run", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "state")
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(enroll.NewStore(dir).StatePath(), []byte("{broken"), 0o600); err != nil {
			t.Fatal(err)
		}
		var out, errBuf bytes.Buffer
		if code := dispatch([]string{"run", "--state-dir", dir, "--listen", "127.0.0.1:0"}, &out, &errBuf); code == 0 {
			t.Fatal("run succeeded with corrupt state.json and missing bundle")
		}
		rep, raw := readStatusJSON(t, dir)
		if rep.Running || rep.State != statusError || !strings.Contains(rep.LastError, "state.json") {
			t.Fatalf("status must report corrupt state.json even when bundle.cbor is missing, got %s", raw)
		}
	})

	t.Run("corrupt_state_bundle_meta_rejected", func(t *testing.T) {
		dir, _, _, _, _ := setupEnrolled(t)
		st := enroll.NewStore(dir)
		s, err := st.LoadState()
		if err != nil {
			t.Fatal(err)
		}
		s.Bundle.BundleHash = "not-valid-hex"
		s.Bundle.ChainPath = nil
		if err := st.SaveState(s); err != nil {
			t.Fatal(err)
		}
		if _, err := st.LoadState(); err == nil {
			t.Fatal("LoadState accepted corrupt bundle anti-rollback metadata")
		}
		var out, errBuf bytes.Buffer
		if code := dispatch([]string{"run", "--state-dir", dir, "--listen", "127.0.0.1:0"}, &out, &errBuf); code == 0 {
			t.Fatal("run succeeded with corrupt state bundle metadata")
		}
		rep, raw := readStatusJSON(t, dir)
		if rep.Running || rep.State != statusError || !strings.Contains(rep.LastError, "bundle_hash") {
			t.Fatalf("status must report corrupt bundle metadata error, got %s", raw)
		}
	})

	t.Run("corrupt_bundle_cbor_on_run", func(t *testing.T) {
		dir, _, _, _, _ := setupEnrolled(t)
		writeStaleConnected(t, dir)
		if err := os.WriteFile(enroll.NewStore(dir).BundlePath(), []byte("not-cbor-bundle"), 0o600); err != nil {
			t.Fatal(err)
		}
		var out, errBuf bytes.Buffer
		if code := dispatch([]string{"run", "--state-dir", dir, "--listen", "127.0.0.1:0"}, &out, &errBuf); code == 0 {
			t.Fatal("run succeeded with corrupt bundle.cbor")
		}
		rep, raw := readStatusJSON(t, dir)
		if rep.Running || rep.State != statusError || !strings.Contains(rep.LastError, "active bundle") {
			t.Fatalf("status must truthfully report corrupt bundle.cbor error, got %s", raw)
		}
	})

	t.Run("corrupt_device_key_on_run", func(t *testing.T) {
		dir, _, _, _, _ := setupEnrolled(t)
		writeStaleConnected(t, dir)
		if err := os.WriteFile(enroll.KeyPath(dir), []byte("{bad key"), 0o600); err != nil {
			t.Fatal(err)
		}
		var out, errBuf bytes.Buffer
		if code := dispatch([]string{"run", "--state-dir", dir, "--listen", "127.0.0.1:0"}, &out, &errBuf); code == 0 {
			t.Fatal("run succeeded with corrupt device.key")
		}
		rep, raw := readStatusJSON(t, dir)
		if rep.Running || rep.State != statusError || !strings.Contains(rep.LastError, "key file") {
			t.Fatalf("status must truthfully report corrupt device.key error, got %s", raw)
		}
	})

	t.Run("corrupt_status_json_self_heals", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.WriteFile(statusFilePath(dir), []byte("{truncated"), 0o600); err != nil {
			t.Fatal(err)
		}
		var out, errBuf bytes.Buffer
		if code := dispatch([]string{"status", "--json", "--state-dir", dir}, &out, &errBuf); code == 0 {
			t.Fatalf("status --json must fail on corrupt status.json, got %s", out.String())
		}
		echo := recoveryEchoServer(t)
		probe := recoveryProbeServer(t)
		hop := newRecoverySocksHop(t)
		cfg := &pathconf.File{
			Version: pathconf.Version,
			Probe: pathconf.Probe{
				Target:    probe.Listener.Addr().String(),
				LightPath: "/generate_204",
				DeepPath:  "/bytes?n=%d",
			},
			Paths: []pathconf.Entry{recoverySocksEntry("p-a", "entry-a", hop.port(), 50)},
		}
		eng, _, _, _ := startRecoveryHeadless(t, dir, cfg, probe.Listener.Addr().String(), 0)
		if err := recoverySocksRoundTrip(eng.ProxyAddr(), echo); err != nil {
			t.Fatal(err)
		}
		waitForStatus(t, dir, "connected after healing corrupt status.json", func(r statusReport) bool {
			return r.Running && r.State == statusConnected && r.Server == "entry-a"
		})
	})

	t.Run("corrupt_state_json_while_running", func(t *testing.T) {
		dir, _, _, _, _ := setupEnrolled(t)
		echo := recoveryEchoServer(t)
		probe := recoveryProbeServer(t)
		hop := newRecoverySocksHop(t)
		cfg := &pathconf.File{
			Version: pathconf.Version,
			Probe: pathconf.Probe{
				Target:    probe.Listener.Addr().String(),
				LightPath: "/generate_204",
				DeepPath:  "/bytes?n=%d",
			},
			Paths: []pathconf.Entry{recoverySocksEntry("p-a", "entry-a", hop.port(), 50)},
		}
		eng, a, live, sw := startRecoveryHeadless(t, dir, cfg, probe.Listener.Addr().String(), 1)
		if err := recoverySocksRoundTrip(eng.ProxyAddr(), echo); err != nil {
			t.Fatal(err)
		}
		waitForStatus(t, dir, "connected before runtime corruption", func(r statusReport) bool {
			return r.Running && r.State == statusConnected && r.BundleSeq == 1
		})

		// Corrupt state.json while the client is running; bundle update must fail
		// without interrupting the active data plane.
		if err := os.WriteFile(enroll.NewStore(dir).StatePath(), []byte("{corrupt"), 0o600); err != nil {
			t.Fatal(err)
		}
		applier := &bundleApplier{live: live, agent: a, status: sw, log: quietLog()}
		u := &enroll.Updater{
			Manager: enroll.NewManager(dir),
			Apply:   applier.apply,
			Applied: 1,
			Log:     quietLog(),
		}
		if err := u.Once(context.Background()); err == nil {
			t.Fatal("expected updater to fail on corrupt state.json")
		}
		if err := recoverySocksRoundTrip(eng.ProxyAddr(), echo); err != nil {
			t.Fatalf("active data plane disrupted by corrupt state.json: %v", err)
		}
		rep, raw := readStatusJSON(t, dir)
		if !rep.Running || rep.State != statusConnected || rep.BundleSeq != 1 {
			t.Fatalf("unexpected status after runtime state corruption: %s", raw)
		}
	})
}

//go:build linux && with_utls

package engine_test

// Conformance against a real Xray server on loopback (as in
// lab/spikes/s10-mesh-outbound): VLESS+Reality+Vision here, VLESS+XHTTP+
// Reality in xray_xhttp_test.go. Needs the with_utls tag (sing-box's
// Reality client); `make test-client` passes the client tags:
//
//	cd client && go test -tags with_utls,with_quic,with_xhttp -run Xray ./engine/
//
// With -race add -gcflags=all=-d=checkptr=0: sing-vmess's Vision code
// does unsafe pointer arithmetic that checkptr rejects.
//
// Xray is taken from $MESHVPN_XRAY or from the cache that
// tools/fetch-xray.sh fills (pinned version and checksum); the test is
// skipped when neither exists.

import (
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"meshvpn.local/core/path"
)

const xrayVersion = "v26.11.9" // keep in sync with tools/fetch-xray.sh

func xrayBinary(t *testing.T) string {
	t.Helper()
	if p := os.Getenv("MESHVPN_XRAY"); p != "" {
		return p
	}
	cache := os.Getenv("MESHVPN_CACHE")
	if cache == "" {
		dir, err := os.UserCacheDir()
		if err != nil {
			t.Skipf("Xray %s unavailable: no cache dir (%v); set MESHVPN_XRAY", xrayVersion, err)
		}
		cache = filepath.Join(dir, "meshvpn")
	}
	bin := filepath.Join(cache, "xray-"+xrayVersion, "xray")
	if _, err := os.Stat(bin); err != nil { //nolint:gosec // test-only cache path
		t.Skipf("Xray %s unavailable (%v): run tools/fetch-xray.sh (make check does) or set MESHVPN_XRAY", xrayVersion, err)
	}
	return bin
}

// tlsTarget is the Reality camouflage site: TLS 1.3 with a throwaway cert.
func tlsTarget(t *testing.T, sni string) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: sni}, DNSNames: []string{sni},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
		MinVersion:   tls.VersionTLS13, NextProtos: []string{"h2", "http/1.1"},
	})
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "camouflage\n")
	}), ReadHeaderTimeout: 5 * time.Second, ErrorLog: log.New(io.Discard, "", 0)}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
	return ln.Addr().String()
}

func freePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	return ln.Addr().(*net.TCPAddr).Port
}

// xrayInbound is one VLESS+Reality inbound of the test server: Vision over
// raw TCP, or XHTTP (mode auto: the client picks stream-up or packet-up)
// when xhttpPath is set.
type xrayInbound struct {
	port      int
	xhttpPath string
}

func visionInbounds(ports ...int) []xrayInbound {
	out := make([]xrayInbound, len(ports))
	for i, p := range ports {
		out[i] = xrayInbound{port: p}
	}
	return out
}

// startXray runs Xray with the given inbounds and returns the Reality
// public key. The process is killed in cleanup.
func startXray(t *testing.T, bin, uuid, sni, target string, ins []xrayInbound) string {
	t.Helper()
	k, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	enc := base64.RawURLEncoding
	var inbounds []any
	for _, in := range ins {
		client := map[string]any{"id": uuid, "flow": "xtls-rprx-vision"}
		stream := map[string]any{
			"network": "tcp", "security": "reality",
			"realitySettings": map[string]any{
				"target": target, "serverNames": []string{sni},
				"privateKey": enc.EncodeToString(k.Bytes()), "shortIds": []string{""},
			},
		}
		if in.xhttpPath != "" {
			client = map[string]any{"id": uuid}
			stream["network"] = "xhttp"
			stream["xhttpSettings"] = map[string]any{"path": in.xhttpPath, "mode": "auto"}
		}
		inbounds = append(inbounds, map[string]any{
			"listen": "127.0.0.1", "port": in.port, "protocol": "vless",
			"settings":       map[string]any{"decryption": "none", "clients": []any{client}},
			"streamSettings": stream,
		})
	}
	cfg, err := json.Marshal(map[string]any{
		"log":      map[string]any{"loglevel": "warning"},
		"inbounds": inbounds,
		"outbounds": []any{map[string]any{
			"protocol": "freedom",
			"settings": map[string]any{"finalRules": []any{map[string]any{"action": "allow", "ip": []string{"127.0.0.0/8"}}}},
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "xray.json")
	if err := os.WriteFile(cfgPath, cfg, 0o600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cmd := exec.CommandContext(ctx, bin, "run", "-c", cfgPath) //nolint:gosec // test binary
	logf, err := os.Create(filepath.Join(dir, "xray.log"))     //nolint:gosec // temp dir
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	cmd.Stdout, cmd.Stderr = logf, logf
	// Xray must never outlive the test, even when the test binary is
	// killed (go test -timeout, ^C) and cleanups do not run: it gets SIGKILL
	// when this process dies, and its whole process group on cancel.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true, Pdeathsig: syscall.SIGKILL}
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
	cmd.WaitDelay = 5 * time.Second
	if err := cmd.Start(); err != nil {
		cancel()
		t.Skipf("cannot start xray: %v", err)
	}
	t.Cleanup(func() {
		cancel()
		_ = cmd.Wait()
		_ = logf.Close()
	})
	deadline := time.Now().Add(10 * time.Second)
	for _, in := range ins {
		p := in.port
		for {
			c, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", p), 200*time.Millisecond)
			if err == nil {
				_ = c.Close()
				break
			}
			if time.Now().After(deadline) {
				out, _ := os.ReadFile(filepath.Join(dir, "xray.log")) //nolint:gosec // temp dir
				t.Fatalf("xray port %d not up: %s", p, out)
			}
			time.Sleep(50 * time.Millisecond)
		}
	}
	return enc.EncodeToString(k.PublicKey().Bytes())
}

func TestXrayRealityPaths(t *testing.T) {
	bin := xrayBinary(t)
	const sni, uuid = "reality.test", "9f0e5c0a-3c1a-4e57-9b1e-2f3d4c5b6a70"
	target := tlsTarget(t, sni)
	pa, pb := freePort(t), freePort(t)
	pub := startXray(t, bin, uuid, sni, target, visionInbounds(pa, pb))
	hop := func(port int) string {
		return fmt.Sprintf(`{"type":"vless","tag":"x","server":"127.0.0.1","server_port":%d,"uuid":%q,"flow":"xtls-rprx-vision",
			"tls":{"enabled":true,"server_name":%q,"utls":{"enabled":true,"fingerprint":"chrome"},
			"reality":{"enabled":true,"public_key":%q,"short_id":""}}}`, port, uuid, sni, pub)
	}
	// X is a test SOCKS hop that blackholes: the hedged dial must win on B.
	b := newBenchWith(t, map[path.PathID]string{"A": hop(pa), "B": hop(pb)}, "A", "B", "X")
	b.hops["X"].blackhole.Store(true)

	a1, _ := b.dial()
	b.dec.set(path.Decision{Path: "B"})
	bc, bid := b.dial()
	if got := b.opened(bid).Path; got != "B" {
		t.Errorf("conn on %s, want B", got)
	}

	ctx := context.Background()
	deep, err := b.eng.Probe(ctx, "A", path.ProbeSpec{Kind: path.ProbeDeep, Timeout: 3 * time.Second, DeepBytes: 131072, NewHandshake: true})
	if err != nil {
		t.Fatal(err)
	}
	r := b.waitEvent("deep probe", func(ev path.Event) bool { return ev.ProbeResult != nil && ev.ProbeResult.Probe == deep }).ProbeResult
	if !r.OK || r.Bytes < 131072 {
		t.Errorf("deep probe over Reality: %+v", *r)
	}
	// A probe without a handshake rides the kept Reality connection.
	if r := b.probeWait("A", path.ProbeSpec{Kind: path.ProbeDeep, Timeout: 3 * time.Second, DeepBytes: 131072}); !r.OK || r.Bytes < 131072 {
		t.Errorf("deep probe over the kept Reality connection: %+v", *r)
	}

	if err := b.eng.ClosePath("A", path.ReasonStall); err != nil {
		t.Fatal(err)
	}
	t.Logf("app side ended %v after ClosePath", waitClosed(t, a1, time.Second))
	if err := roundTrip(bc); err != nil {
		t.Errorf("conn on B broken: %v", err)
	}

	b.dec.set(path.Decision{Path: "X", Backup: "B", HedgeDelay: 150 * time.Millisecond})
	start := time.Now()
	_, hid := b.dial()
	if op := b.opened(hid); op.Path != "B" || !op.Hedged {
		t.Errorf("hedged ConnOpened = %+v", *op)
	}
	if took := time.Since(start); took > time.Second {
		t.Errorf("hedged dial over Reality took %v", took)
	}
	b.waitEvent("SocketInfo(B)", func(ev path.Event) bool { return ev.SocketInfo != nil && ev.SocketInfo.Path == "B" })
}

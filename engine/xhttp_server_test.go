//go:build linux && with_utls && with_xhttp

package engine_test

// Conformance of the meshbox XHTTP *server* (the patch
// engine/patches/0100-xhttp-server.patch on top of sing-box-lx). A meshbox
// VLESS inbound with the xhttp transport runs in process; two kinds of
// clients talk to it:
//
//   - TestXrayXHTTPServer: the pinned Xray binary (tools/fetch-xray.sh) as
//     the XHTTP client over Reality, in stream-up and packet-up;
//   - TestMeshboxXHTTPServer: our own client (an in-process sing-box-lx box
//     with the xhttp outbound transport) over Reality and over plain TLS.
//
// Every mode is checked for data integrity on 1 KiB and 4 MiB echoes,
// several concurrent sessions, and an abrupt client close: the server must
// drop the session and close the upstream connection promptly.

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/include"
	"github.com/sagernet/sing-box/option"
	sjson "github.com/sagernet/sing/common/json"
)

const (
	xsUUID = "6f1d2c3b-4a59-4e7d-8c1b-2a3f4e5d6c7b"
	xsSNI  = "reality.test"
	xsPath = "/xs"
)

var xsModes = []string{"stream-up", "packet-up"}

// countingEcho echoes every TCP connection and counts the open ones, so a
// test can see the server close its upstream side after a client vanished.
type countingEcho struct {
	addr   string
	active atomic.Int64
}

func newCountingEcho(t *testing.T) *countingEcho {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	e := &countingEcho{addr: ln.Addr().String()}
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
			e.active.Add(1)
			wg.Add(1)
			go func() {
				defer wg.Done()
				_, _ = io.Copy(c, c)
				_ = c.Close()
				e.active.Add(-1)
				mu.Lock()
				delete(conns, c)
				mu.Unlock()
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
	return e
}

// waitActive waits until the echo has at most want open connections.
func (e *countingEcho) waitActive(t *testing.T, want int64, limit time.Duration) time.Duration {
	t.Helper()
	start := time.Now()
	for e.active.Load() > want {
		if time.Since(start) > limit {
			t.Fatalf("upstream connections still open after %v: %d, want <= %d", limit, e.active.Load(), want)
		}
		time.Sleep(20 * time.Millisecond)
	}
	return time.Since(start)
}

// startSingBox builds and starts an in-process sing-box-lx box from a JSON
// config and closes it in cleanup.
func startSingBox(t *testing.T, cfg map[string]any) *box.Box {
	t.Helper()
	raw, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	ctx = box.Context(ctx, include.InboundRegistry(), include.OutboundRegistry(), include.EndpointRegistry(),
		include.DNSTransportRegistry(), include.ServiceRegistry(), include.CertificateProviderRegistry())
	opts, err := sjson.UnmarshalExtendedContext[option.Options](ctx, raw)
	if err != nil {
		cancel()
		t.Fatalf("parse box config: %v", err)
	}
	b, err := box.New(box.Options{Context: ctx, Options: opts})
	if err != nil {
		cancel()
		t.Fatalf("box.New: %v", err)
	}
	if err := b.Start(); err != nil {
		_ = b.Close()
		cancel()
		t.Fatalf("box start: %v", err)
	}
	t.Cleanup(func() {
		_ = b.Close()
		cancel()
	})
	return b
}

// realityKeys returns a fresh X25519 pair in the base64url form both
// sing-box and Xray use.
func realityKeys(t *testing.T) (priv, pub string) {
	t.Helper()
	k, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	enc := base64.RawURLEncoding
	return enc.EncodeToString(k.Bytes()), enc.EncodeToString(k.PublicKey().Bytes())
}

// selfSignedPEM returns a throwaway certificate and key for name.
func selfSignedPEM(t *testing.T, name string) (certPEM, keyPEM string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: name}, DNSNames: []string{name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	kder, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kder}))
}

func pemLines(s string) []string { return strings.Split(strings.TrimSpace(s), "\n") }

// xsServer is a running meshbox XHTTP server.
type xsServer struct {
	port int
	pub  string // Reality public key; empty for plain TLS
	cert string // PEM certificate for plain TLS
}

// startXHTTPServer starts a meshbox VLESS+XHTTP inbound on loopback, over
// Reality (reality=true) or plain TLS, accepting stream-up and packet-up.
func startXHTTPServer(t *testing.T, reality bool) *xsServer {
	t.Helper()
	s := &xsServer{port: freePort(t)}
	tlsOpts := map[string]any{"enabled": true, "server_name": xsSNI}
	if reality {
		target := tlsTarget(t, xsSNI)
		host, portStr, _ := net.SplitHostPort(target)
		var tport int
		_, _ = fmt.Sscan(portStr, &tport)
		var priv string
		priv, s.pub = realityKeys(t)
		tlsOpts["reality"] = map[string]any{
			"enabled":     true,
			"handshake":   map[string]any{"server": host, "server_port": tport},
			"private_key": priv, "short_id": []string{""},
		}
	} else {
		var key string
		s.cert, key = selfSignedPEM(t, xsSNI)
		tlsOpts["certificate"] = pemLines(s.cert)
		tlsOpts["key"] = pemLines(key)
	}
	startSingBox(t, map[string]any{
		"log": map[string]any{"level": "warn"},
		"inbounds": []any{map[string]any{
			"type": "vless", "tag": "xhttp-in", "listen": "127.0.0.1", "listen_port": s.port,
			"users":     []any{map[string]any{"name": "u", "uuid": xsUUID}},
			"tls":       tlsOpts,
			"transport": map[string]any{"type": "xhttp", "path": xsPath},
		}},
		"outbounds": []any{map[string]any{"type": "direct", "tag": "direct"}},
	})
	waitTCP(t, s.port)
	return s
}

func waitTCP(t *testing.T, port int) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		c, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 200*time.Millisecond)
		if err == nil {
			_ = c.Close()
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("port %d not up: %v", port, err)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// startMeshboxClient starts our client (a box with a mixed inbound and a
// VLESS+XHTTP outbound) and returns its SOCKS address.
func startMeshboxClient(t *testing.T, s *xsServer, mode string) string {
	t.Helper()
	tlsOpts := map[string]any{"enabled": true, "server_name": xsSNI}
	if s.pub != "" {
		tlsOpts["utls"] = map[string]any{"enabled": true, "fingerprint": "chrome"}
		tlsOpts["reality"] = map[string]any{"enabled": true, "public_key": s.pub, "short_id": ""}
	} else {
		tlsOpts["certificate"] = pemLines(s.cert)
	}
	port := freePort(t)
	startSingBox(t, map[string]any{
		"log": map[string]any{"level": "warn"},
		"inbounds": []any{map[string]any{
			"type": "mixed", "tag": "in", "listen": "127.0.0.1", "listen_port": port,
		}},
		"outbounds": []any{map[string]any{
			"type": "vless", "tag": "xhttp-out", "server": "127.0.0.1", "server_port": s.port, "uuid": xsUUID,
			"tls": tlsOpts,
			"transport": map[string]any{
				"type": "xhttp", "path": xsPath, "mode": mode, "x_padding_bytes": "100-1000",
			},
		}},
	})
	waitTCP(t, port)
	return fmt.Sprintf("127.0.0.1:%d", port)
}

// xrayProc is an Xray client process.
type xrayProc struct {
	socks string
	kill  func()
}

// startXrayXHTTPClient runs Xray as a SOCKS-to-VLESS+XHTTP+Reality client.
func startXrayXHTTPClient(t *testing.T, bin string, s *xsServer, mode string) *xrayProc {
	t.Helper()
	socksPort := freePort(t)
	cfg, err := json.Marshal(map[string]any{
		"log": map[string]any{"loglevel": "warning"},
		"inbounds": []any{map[string]any{
			"listen": "127.0.0.1", "port": socksPort, "protocol": "socks",
			"settings": map[string]any{"auth": "noauth", "udp": false},
		}},
		"outbounds": []any{map[string]any{
			"protocol": "vless",
			"settings": map[string]any{"vnext": []any{map[string]any{
				"address": "127.0.0.1", "port": s.port,
				"users": []any{map[string]any{"id": xsUUID, "encryption": "none"}},
			}}},
			"streamSettings": map[string]any{
				"network": "xhttp", "security": "reality",
				"realitySettings": map[string]any{
					"serverName": xsSNI, "publicKey": s.pub, "shortId": "", "fingerprint": "chrome",
				},
				"xhttpSettings": map[string]any{"path": xsPath, "mode": mode},
			},
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "xray-client.json")
	if err := os.WriteFile(cfgPath, cfg, 0o600); err != nil {
		t.Fatal(err)
	}
	logPath := filepath.Join(dir, "xray.log")
	logf, err := os.Create(logPath) //nolint:gosec // temp dir
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(bin, "run", "-c", cfgPath) //nolint:gosec // test binary
	cmd.Stdout, cmd.Stderr = logf, logf
	// As startXray: never outlive the test process.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true, Pdeathsig: syscall.SIGKILL}
	if err := cmd.Start(); err != nil {
		_ = logf.Close()
		skipOrFatalXray(t, "cannot start xray: %v", err)
	}
	var once sync.Once
	kill := func() {
		once.Do(func() {
			_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
			_ = cmd.Wait()
			_ = logf.Close()
		})
	}
	t.Cleanup(func() {
		kill()
		if t.Failed() {
			out, _ := os.ReadFile(logPath) //nolint:gosec // temp dir
			t.Logf("xray client log:\n%s", out)
		}
	})
	waitTCP(t, socksPort)
	return &xrayProc{socks: fmt.Sprintf("127.0.0.1:%d", socksPort), kill: kill}
}

// echoTransfer sends n random bytes through c and checks that the same
// bytes come back.
func echoTransfer(c net.Conn, n int, limit time.Duration) error {
	data := make([]byte, n)
	if _, err := rand.Read(data); err != nil {
		return err
	}
	_ = c.SetDeadline(time.Now().Add(limit))
	defer func() { _ = c.SetDeadline(time.Time{}) }()
	werr := make(chan error, 1)
	go func() {
		_, err := c.Write(data)
		werr <- err
	}()
	got := make([]byte, n)
	if _, err := io.ReadFull(c, got); err != nil {
		return fmt.Errorf("read %d bytes: %w", n, err)
	}
	if err := <-werr; err != nil {
		return fmt.Errorf("write: %w", err)
	}
	if !bytes.Equal(got, data) {
		return fmt.Errorf("echo of %d bytes differs", n)
	}
	return nil
}

// checkTransfers runs the shared data checks through a SOCKS client.
func checkTransfers(t *testing.T, socks string, echo *countingEcho) {
	t.Helper()
	dial := func(t *testing.T) net.Conn {
		t.Helper()
		c, err := socks5Dial(socks, echo.addr)
		if err != nil {
			t.Fatalf("socks dial: %v", err)
		}
		t.Cleanup(func() { _ = c.Close() })
		return c
	}
	for _, size := range []int{1 << 10, 4 << 20} {
		t.Run(fmt.Sprintf("echo-%dKiB", size>>10), func(t *testing.T) {
			if err := echoTransfer(dial(t), size, 60*time.Second); err != nil {
				t.Fatal(err)
			}
		})
	}
	t.Run("concurrent", func(t *testing.T) {
		const sessions, size = 8, 256 << 10
		conns := make([]net.Conn, sessions)
		for i := range conns {
			conns[i] = dial(t)
		}
		errs := make(chan error, sessions)
		for _, c := range conns {
			go func() { errs <- echoTransfer(c, size, 60*time.Second) }()
		}
		for range conns {
			if err := <-errs; err != nil {
				t.Error(err)
			}
		}
	})
}

// settled checks that the sessions of earlier subtests, closed by their
// clients, released their upstream side on the server too.
func settled(t *testing.T, echo *countingEcho) {
	t.Helper()
	echo.waitActive(t, 0, 15*time.Second)
}

// abruptClose starts a large transfer through c, calls cut mid-stream and
// checks that the server closes its upstream side within limit.
func abruptClose(t *testing.T, c net.Conn, echo *countingEcho, cut func()) {
	t.Helper()
	go func() {
		chunk := make([]byte, 64<<10)
		for {
			if _, err := c.Write(chunk); err != nil {
				return
			}
		}
	}()
	// Wait until the echo really carries this session.
	got := 0
	_ = c.SetReadDeadline(time.Now().Add(20 * time.Second))
	buf := make([]byte, 64<<10)
	for got < 256<<10 {
		n, err := c.Read(buf)
		if err != nil {
			t.Fatalf("read before cut: %v", err)
		}
		got += n
	}
	if n := echo.active.Load(); n != 1 {
		t.Fatalf("upstream connections before the cut: %d, want 1", n)
	}
	cut()
	took := echo.waitActive(t, 0, 15*time.Second)
	t.Logf("upstream closed %v after the client vanished", took)
}

func TestXrayXHTTPServer(t *testing.T) {
	bin := xrayBinary(t)
	srv := startXHTTPServer(t, true)
	echo := newCountingEcho(t)
	for _, mode := range xsModes {
		t.Run(mode, func(t *testing.T) {
			x := startXrayXHTTPClient(t, bin, srv, mode)
			checkTransfers(t, x.socks, echo)
			t.Run("abrupt-close", func(t *testing.T) {
				settled(t, echo)
				victim := startXrayXHTTPClient(t, bin, srv, mode)
				c, err := socks5Dial(victim.socks, echo.addr)
				if err != nil {
					t.Fatal(err)
				}
				defer func() { _ = c.Close() }()
				abruptClose(t, c, echo, victim.kill)
				// The server outlives the vanished client.
				c2, err := socks5Dial(x.socks, echo.addr)
				if err != nil {
					t.Fatal(err)
				}
				defer func() { _ = c2.Close() }()
				if err := echoTransfer(c2, 1<<10, 20*time.Second); err != nil {
					t.Fatalf("after abrupt close: %v", err)
				}
			})
		})
	}
}

func TestMeshboxXHTTPServer(t *testing.T) {
	for _, sec := range []string{"reality", "tls"} {
		t.Run(sec, func(t *testing.T) {
			srv := startXHTTPServer(t, sec == "reality")
			echo := newCountingEcho(t)
			for _, mode := range xsModes {
				t.Run(mode, func(t *testing.T) {
					socks := startMeshboxClient(t, srv, mode)
					checkTransfers(t, socks, echo)
					t.Run("abrupt-close", func(t *testing.T) {
						settled(t, echo)
						c, err := socks5Dial(socks, echo.addr)
						if err != nil {
							t.Fatal(err)
						}
						abruptClose(t, c, echo, func() { _ = c.Close() })
					})
				})
			}
		})
	}
}

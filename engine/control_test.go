package engine_test

import (
	"bufio"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"meshvpn.local/client/engine"
	"meshvpn.local/core/path"
)

// connectVia sends one HTTP CONNECT to the control proxy.
func connectVia(t *testing.T, proxy, user, pass, target string) (net.Conn, int) {
	t.Helper()
	c, err := net.DialTimeout("tcp", proxy, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	auth := base64.StdEncoding.EncodeToString([]byte(user + ":" + pass))
	if _, err := fmt.Fprintf(c, "CONNECT %s HTTP/1.1\r\nHost: %s\r\nProxy-Authorization: Basic %s\r\n\r\n", target, target, auth); err != nil {
		t.Fatal(err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(c), &http.Request{Method: http.MethodConnect})
	if err != nil {
		return c, 0
	}
	_ = resp.Body.Close()
	return c, resp.StatusCode
}

// TestControlProxyUsesMesh: the control proxy (issue #19) needs its
// credentials, and what it accepts is decided by the Decider and carried
// by a mesh path, also when a TUN-less engine has a mixed inbound too.
func TestControlProxyUsesMesh(t *testing.T) {
	hop := newSocksHop(t)
	echo := echoServer(t)
	dec := &switchDecider{}
	dec.set(path.Decision{Path: "A", Reason: path.ReasonPrimary})
	eng, err := engine.New(engine.Config{
		Control: &engine.ControlConfig{Listen: "127.0.0.1:0", Username: "u", Password: "secret"},
		Decider: dec,
		Resolver: func(path.PathSpec) ([]json.RawMessage, error) {
			return []json.RawMessage{json.RawMessage(fmt.Sprintf(
				`{"type":"socks","tag":"x","server":"127.0.0.1","server_port":%d,"version":"5"}`, hop.port()))}, nil
		},
		DialTimeout: 2 * time.Second,
		LogLevel:    "error",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := eng.Start(); err != nil {
		t.Fatal(err)
	}
	go func() {
		for range eng.Events() { //nolint:revive // drain
		}
	}()
	t.Cleanup(func() { _ = eng.Shutdown() })
	if err := eng.EnsurePaths(t.Context(), specs("A")); err != nil {
		t.Fatal(err)
	}
	ctl := eng.ControlAddr()
	if ctl == "" || ctl == eng.ProxyAddr() || !strings.HasPrefix(ctl, "127.0.0.1:") {
		t.Fatalf("ControlAddr = %q (proxy %q)", ctl, eng.ProxyAddr())
	}

	if _, code := connectVia(t, ctl, "u", "wrong", echo); code == http.StatusOK {
		t.Fatal("control proxy accepted wrong credentials")
	}
	c, code := connectVia(t, ctl, "u", "secret", echo)
	if code != http.StatusOK {
		t.Fatalf("CONNECT status %d", code)
	}
	if err := roundTrip(c); err != nil {
		t.Fatalf("round trip: %v", err)
	}
	if n := hop.accepted.Load(); n != 1 {
		t.Fatalf("hop accepted %d connections, want 1 (control traffic must take the mesh path)", n)
	}

	// No path: the control proxy fails instead of leaving any other way.
	// (The HTTP inbound may answer 200 before the outbound dial; the
	// connection then closes without carrying data.)
	dec.set(path.Decision{Reject: true, Reason: path.ReasonNoPath})
	if c, code := connectVia(t, ctl, "u", "secret", echo); code == http.StatusOK {
		if err := roundTrip(c); err == nil {
			t.Fatal("control proxy carried data without a path")
		}
	}
	if n := hop.accepted.Load(); n != 1 {
		t.Fatalf("hop accepted %d connections after reject, want 1", n)
	}
}

func TestControlProxyMustBeLoopback(t *testing.T) {
	_, err := engine.New(engine.Config{
		Control:  &engine.ControlConfig{Listen: "0.0.0.0:0", Username: "u", Password: "p"},
		Decider:  &switchDecider{},
		Resolver: func(path.PathSpec) ([]json.RawMessage, error) { return nil, nil },
	})
	if err == nil {
		t.Fatal("non-loopback control proxy accepted")
	}
	_, err = engine.New(engine.Config{
		Control:  &engine.ControlConfig{Listen: "127.0.0.1:0"},
		Decider:  &switchDecider{},
		Resolver: func(path.PathSpec) ([]json.RawMessage, error) { return nil, nil },
	})
	if err == nil {
		t.Fatal("control proxy without credentials accepted")
	}
}

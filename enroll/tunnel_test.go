package enroll

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"meshvpn.local/core/crypto"
)

// dialLog records which channel dialed which authority, in order.
type dialLog struct {
	mu    sync.Mutex
	calls []string
}

func (l *dialLog) add(s string) {
	l.mu.Lock()
	l.calls = append(l.calls, s)
	l.mu.Unlock()
}

func (l *dialLog) get() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]string(nil), l.calls...)
}

// blocked is a dialer for which addr is unreachable (a censor), passing
// every other address through.
func blocked(log *dialLog, name string, unreachable ...string) func(ctx context.Context, network, addr string) (net.Conn, error) {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		log.add(name + " " + addr)
		for _, u := range unreachable {
			if u == addr {
				return nil, errors.New(name + ": unreachable")
			}
		}
		var d net.Dialer
		return d.DialContext(ctx, network, addr)
	}
}

// enrolledTwoAuthorities enrolls a device (directly) against two healthy
// authorities and returns the manager, the stubs and their host:port.
func enrolledTwoAuthorities(t *testing.T) (*Manager, *testWorld, crypto.BoxPublicKey, []*testAuthorityStub, []string) {
	t.Helper()
	w := newTestWorld(t)
	dir := t.TempDir()
	pub, err := GenerateKey(dir, false)
	if err != nil {
		t.Fatal(err)
	}
	_, tok := w.bundleToken(t, 0)
	a1 := newTestAuthorityStub(t, w, tok, pub)
	a2 := newTestAuthorityStub(t, w, tok, pub)
	b1 := w.makeBundle(t, bundleOpts{seq: 1, devicePub: pub, entryIPByte: 11})
	a1.setBundle(b1, 1, 0x01)
	a2.setBundle(b1, 1, 0x01)
	inv := &Invite{
		Version:     InviteVersion,
		NetworkID:   hex.EncodeToString(w.netID[:]),
		DeviceID:    hex.EncodeToString(w.deviceID),
		BundleToken: tok,
		Authorities: []Authority{a1.authorityWithPinKey(), a2.authorityWithPinKey()},
	}
	mgr := NewManager(dir)
	mgr.shuffle = func([]Authority) {} // the tests assume the invite's order
	mgr.Store.WithClock(func() time.Time { return w.baseTime.Add(time.Minute) })
	if _, err := mgr.Enroll(context.Background(), inv, false); err != nil {
		t.Fatal(err)
	}
	// seq=2 is available on both authorities.
	b2 := w.makeBundle(t, bundleOpts{seq: 2, devicePub: pub, entryIPByte: 12})
	a1.setBundle(b2, 2, 0x02)
	a2.setBundle(b2, 2, 0x02)
	addrs := []string{strings.TrimPrefix(a1.srv.URL, "https://"), strings.TrimPrefix(a2.srv.URL, "https://")}
	return mgr, w, pub, []*testAuthorityStub{a1, a2}, addrs
}

// TestUpdatePrefersDirect: when an authority is reachable directly the
// tunnel is never dialed (issue #19, rule 1).
func TestUpdatePrefersDirect(t *testing.T) {
	mgr, _, _, _, addrs := enrolledTwoAuthorities(t)
	var log dialLog
	mgr.Client.DialContext = blocked(&log, "direct", addrs[0]) // a1 blocked, a2 reachable
	mgr.Fallback = []Channel{{Name: ChannelTunnel, Dial: blocked(&log, "tunnel")}}
	res, err := mgr.Update(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if res.Channel != ChannelDirect || res.Seq != 2 || res.Status != UpdateUpdated {
		t.Fatalf("result = %+v, want seq=2 over direct", res)
	}
	want := []string{"direct " + addrs[0], "direct " + addrs[1]}
	if got := log.get(); strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("dials = %v, want %v", got, want)
	}
}

// TestUpdateFallsBackToTunnel: no authority reachable directly → every
// authority is tried again, in the same order, through the tunnel
// (issue #19, rule 2); the bundle is verified and installed as usual.
func TestUpdateFallsBackToTunnel(t *testing.T) {
	mgr, _, _, _, addrs := enrolledTwoAuthorities(t)
	var log dialLog
	mgr.Client.DialContext = blocked(&log, "direct", addrs...)
	mgr.Fallback = []Channel{
		{Name: ChannelTunnel, Dial: blocked(&log, "tunnel", addrs[0])}, // a1 also down behind the tunnel
		{Name: "never", Dial: blocked(&log, "never")},
	}
	res, err := mgr.Update(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if res.Channel != ChannelTunnel || res.Seq != 2 || res.Status != UpdateUpdated {
		t.Fatalf("result = %+v, want seq=2 over tunnel", res)
	}
	want := []string{"direct " + addrs[0], "direct " + addrs[1], "tunnel " + addrs[0], "tunnel " + addrs[1]}
	if got := log.get(); strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("dials = %v, want %v", got, want)
	}
	if v, err := mgr.Store.LoadActiveVerified(); err != nil || v.Verified.Bundle.Seq != 2 {
		t.Fatalf("active bundle after tunnel update: %v %v", v, err)
	}
	// Up to date now: not_modified, still over the tunnel.
	res, err = mgr.Update(context.Background())
	if err != nil || res.Status != UpdateNotModified || res.Channel != ChannelTunnel {
		t.Fatalf("second update = %+v, %v", res, err)
	}
}

// TestUpdateFallbackStillVerifies: a fallback channel needs no trust: a
// bundle with a bad signature fetched through it is rejected.
func TestUpdateFallbackStillVerifies(t *testing.T) {
	mgr, w, pub, stubs, addrs := enrolledTwoAuthorities(t)
	bad := w.makeBundle(t, bundleOpts{seq: 3, devicePub: pub, corruptSig: true})
	stubs[0].setBundle(bad, 3, 0x03)
	stubs[1].setBundle(bad, 3, 0x03)
	var log dialLog
	mgr.Client.DialContext = blocked(&log, "direct", addrs...)
	mgr.Fallback = []Channel{{Name: ChannelTunnel, Dial: blocked(&log, "tunnel")}}
	if _, err := mgr.Update(context.Background()); err == nil || !strings.Contains(err.Error(), "channel tunnel") {
		t.Fatalf("Update accepted a bad bundle over the tunnel: %v", err)
	}
	if v, err := mgr.Store.LoadActiveVerified(); err != nil || v.Verified.Bundle.Seq != 1 {
		t.Fatalf("active bundle changed: %v %v", v, err)
	}
}

// TestUpdateAllChannelsFail reports every channel.
func TestUpdateAllChannelsFail(t *testing.T) {
	mgr, _, _, _, addrs := enrolledTwoAuthorities(t)
	var log dialLog
	mgr.Client.DialContext = blocked(&log, "direct", addrs...)
	mgr.Fallback = []Channel{{Name: ChannelTunnel, Dial: blocked(&log, "tunnel", addrs...)}}
	_, err := mgr.Update(context.Background())
	if err == nil || !strings.Contains(err.Error(), "channel direct") || !strings.Contains(err.Error(), "channel tunnel") {
		t.Fatalf("err = %v", err)
	}
	if n := len(log.get()); n != 4 {
		t.Fatalf("dials = %d, want 4", n)
	}
}

// TestEnrollIgnoresFallback: first enrollment without a directly reachable
// authority is out of scope (issue #19, rule 3).
func TestEnrollIgnoresFallback(t *testing.T) {
	w := newTestWorld(t)
	dir := t.TempDir()
	pub, err := GenerateKey(dir, false)
	if err != nil {
		t.Fatal(err)
	}
	_, tok := w.bundleToken(t, 0)
	a := newTestAuthorityStub(t, w, tok, pub)
	a.setBundle(w.makeBundle(t, bundleOpts{seq: 1, devicePub: pub, entryIPByte: 11}), 1, 0x01)
	addr := strings.TrimPrefix(a.srv.URL, "https://")
	mgr := NewManager(dir)
	mgr.Store.WithClock(func() time.Time { return w.baseTime.Add(time.Minute) })
	var log dialLog
	mgr.Client.DialContext = blocked(&log, "direct", addr)
	mgr.Fallback = []Channel{{Name: ChannelTunnel, Dial: blocked(&log, "tunnel")}}
	inv := &Invite{
		Version: InviteVersion, NetworkID: hex.EncodeToString(w.netID[:]), DeviceID: hex.EncodeToString(w.deviceID),
		BundleToken: tok, Authorities: []Authority{a.authorityWithPinKey()},
	}
	if _, err := mgr.Enroll(context.Background(), inv, false); err == nil {
		t.Fatal("Enroll succeeded without a directly reachable authority")
	}
	for _, c := range log.get() {
		if strings.HasPrefix(c, "tunnel") {
			t.Fatalf("Enroll used the tunnel: %v", log.get())
		}
	}
}

// connectProxy is a minimal HTTP CONNECT proxy with Basic auth (the role
// of the engine's control inbound).
func connectProxy(t *testing.T, user, pass string) (addr string, accepted *int) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	var mu sync.Mutex
	n := 0
	want := "Basic " + base64.StdEncoding.EncodeToString([]byte(user+":"+pass))
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = c.Close() }()
				br := bufio.NewReader(c)
				req, err := http.ReadRequest(br)
				if err != nil || req.Method != http.MethodConnect {
					return
				}
				if req.Header.Get("Proxy-Authorization") != want {
					_, _ = io.WriteString(c, "HTTP/1.1 407 Proxy Authentication Required\r\n\r\n")
					return
				}
				up, err := net.Dial("tcp", req.Host)
				if err != nil {
					_, _ = io.WriteString(c, "HTTP/1.1 502 Bad Gateway\r\n\r\n")
					return
				}
				defer func() { _ = up.Close() }()
				mu.Lock()
				n++
				mu.Unlock()
				_, _ = io.WriteString(c, "HTTP/1.1 200 Connection established\r\n\r\n")
				go func() { _, _ = io.Copy(up, br) }()
				_, _ = io.Copy(c, up)
			}()
		}
	}()
	return ln.Addr().String(), &n
}

// TestTunnelInfoChannel: the advertisement written by a running engine
// yields a working channel; wrong credentials fail; pinning still holds.
func TestTunnelInfoChannel(t *testing.T) {
	mgr, _, _, _, addrs := enrolledTwoAuthorities(t)
	ti, err := NewTunnelInfo()
	if err != nil {
		t.Fatal(err)
	}
	proxy, accepted := connectProxy(t, ti.Username, ti.Password)
	ti.Proxy = proxy
	dir := mgr.Store.Dir()
	if err := WriteTunnelInfo(dir, ti); err != nil {
		t.Fatal(err)
	}
	assertPrivateFile(t, filepath.Join(dir, tunnelInfoFile))
	loaded, err := LoadTunnelInfo(dir)
	if err != nil || *loaded != *ti {
		t.Fatalf("LoadTunnelInfo = %+v, %v", loaded, err)
	}
	var log dialLog
	mgr.Client.DialContext = blocked(&log, "direct", addrs...)
	mgr.Fallback = []Channel{loaded.Channel()}
	res, err := mgr.Update(context.Background())
	if err != nil || res.Channel != ChannelTunnel || res.Seq != 2 {
		t.Fatalf("update via proxy = %+v, %v", res, err)
	}
	if *accepted == 0 {
		t.Fatal("proxy not used")
	}

	bad := *loaded
	bad.Password = "wrong"
	if _, err := DialHTTPConnect(context.Background(), nil, bad.Proxy, bad.Username, bad.Password, "tcp", addrs[0]); err == nil || !strings.Contains(err.Error(), "407") {
		t.Fatalf("wrong credentials: %v", err)
	}

	// Another instance's advertisement is left alone; ours is removed.
	other := *loaded
	other.PID++
	if err := RemoveTunnelInfo(dir, &other); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadTunnelInfo(dir); err != nil {
		t.Fatalf("foreign remove deleted the file: %v", err)
	}
	if err := RemoveTunnelInfo(dir, loaded); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadTunnelInfo(dir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("after remove: %v", err)
	}
}

func TestTunnelInfoRejectsNonLoopback(t *testing.T) {
	ti, err := NewTunnelInfo()
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{"", "192.0.2.1:1080", "0.0.0.0:1080", "127.0.0.1:0", "localhost:1080"} {
		ti.Proxy = p
		if err := WriteTunnelInfo(t.TempDir(), ti); err == nil {
			t.Errorf("proxy %q accepted", p)
		}
	}
}

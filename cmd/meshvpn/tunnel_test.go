package main

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"meshvpn.local/client/engine"
	"meshvpn.local/client/enroll"
	"meshvpn.local/core/path"
)

// redirectHop is a SOCKS5 hop (no auth, CONNECT) that connects every
// request to target: the "entry node" that can reach an authority the
// device cannot reach directly.
func redirectHop(t *testing.T, target string) (port int, accepted func() int) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	n := make(chan struct{}, 64)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = c.Close() }()
				buf := make([]byte, 262)
				if _, err := io.ReadFull(c, buf[:2]); err != nil {
					return
				}
				if _, err := io.ReadFull(c, buf[:buf[1]]); err != nil {
					return
				}
				_, _ = c.Write([]byte{5, 0})
				if _, err := io.ReadFull(c, buf[:4]); err != nil {
					return
				}
				switch buf[3] {
				case 1:
					_, err = io.ReadFull(c, buf[:4+2])
				case 4:
					_, err = io.ReadFull(c, buf[:16+2])
				case 3:
					if _, err = io.ReadFull(c, buf[:1]); err == nil {
						_, err = io.ReadFull(c, buf[:int(buf[0])+2])
					}
				}
				if err != nil {
					return
				}
				up, err := net.Dial("tcp", target)
				if err != nil {
					_, _ = c.Write([]byte{5, 5, 0, 1, 0, 0, 0, 0, 0, 0})
					return
				}
				defer func() { _ = up.Close() }()
				n <- struct{}{}
				reply := []byte{5, 0, 0, 1, 127, 0, 0, 1, 0, 0}
				binary.BigEndian.PutUint16(reply[8:], 1)
				_, _ = c.Write(reply)
				go func() { _, _ = io.Copy(up, c) }()
				_, _ = io.Copy(c, up)
			}()
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port, func() int { return len(n) }
}

type fixedDecider struct{ d path.Decision }

func (f fixedDecider) Route(path.ConnMeta) path.Decision { return f.d }

// TestBundleUpdateThroughTunnel is the issue #19 end-to-end case: the
// enrolled device cannot reach its authority directly, a running engine
// advertises its control proxy, and `meshvpn bundle update` fetches the
// bundle through the engine's mesh path (to an entry that reaches the
// authority). Without the engine the update fails.
func TestBundleUpdateThroughTunnel(t *testing.T) {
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
	setBundle(f.makeBundle(t, key.Public, 1, 10, false), 1)
	inv := &enroll.Invite{
		Version: enroll.InviteVersion, NetworkID: hex.EncodeToString(f.netID[:]), DeviceID: hex.EncodeToString(f.deviceID),
		BundleToken: tok, Authorities: []enroll.Authority{authCfg},
	}
	invPath := filepath.Join(t.TempDir(), "invite.json")
	invBytes, _ := json.Marshal(inv)
	if err := os.WriteFile(invPath, invBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	if code := dispatch([]string{"enroll", invPath, "--state-dir", stateDir}, &out, &errBuf); code != 0 {
		t.Fatalf("enroll: %s", errBuf.String())
	}

	// The censor: the authority's address becomes unreachable directly
	// (a closed port); only the entry node can reach the real server.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	blockedAddr := ln.Addr().String()
	_ = ln.Close()
	st := enroll.NewStore(stateDir)
	s, err := st.LoadState()
	if err != nil {
		t.Fatal(err)
	}
	s.Authorities[0].URL = "https://" + blockedAddr
	if err := st.SaveState(s); err != nil {
		t.Fatal(err)
	}
	setBundle(f.makeBundle(t, key.Public, 2, 11, false), 2)

	update := func() (int, string, string) {
		var o, e bytes.Buffer
		code := dispatch([]string{"bundle", "update", "--state-dir", stateDir, "--timeout", "5s"}, &o, &e)
		return code, o.String(), e.String()
	}
	if code, o, e := update(); code == 0 {
		t.Fatalf("update without tunnel succeeded: %s %s", o, e)
	}

	hopPort, hopAccepted := redirectHop(t, srv.Listener.Addr().String())
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	at := newAuthorityTunnel(stateDir, log)
	eng, err := engine.New(engine.Config{
		Control: at.engineConfig(),
		Decider: fixedDecider{path.Decision{Path: "A", Reason: path.ReasonPrimary}},
		Resolver: func(path.PathSpec) ([]json.RawMessage, error) {
			return []json.RawMessage{json.RawMessage(fmt.Sprintf(
				`{"type":"socks","tag":"x","server":"127.0.0.1","server_port":%d,"version":"5"}`, hopPort))}, nil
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
	if err := eng.EnsurePaths(t.Context(), []path.PathSpec{{ID: "A", Hops: []path.Hop{{Node: "A", Transport: "socks"}}}}); err != nil {
		t.Fatal(err)
	}
	at.publish(eng, log)

	code, o, e := update()
	if code != 0 {
		t.Fatalf("update through tunnel: exit=%d stderr=%s", code, e)
	}
	if !strings.Contains(o, "seq=2") || !strings.Contains(o, "channel=tunnel") {
		t.Fatalf("stdout = %q, want seq=2 channel=tunnel", o)
	}
	if !strings.Contains(e, `"channel":"tunnel"`) || strings.Contains(e, at.info.Password) || strings.Contains(e, tok) {
		t.Fatalf("stderr log = %s", e)
	}
	if hopAccepted() == 0 {
		t.Fatal("entry hop not used")
	}

	// Engine stops: the advertisement goes, the fallback with it.
	at.withdraw(log)
	if _, err := enroll.LoadTunnelInfo(stateDir); err == nil {
		t.Fatal("tunnel info left after withdraw")
	}
	if code, o, e := update(); code == 0 {
		t.Fatalf("update after withdraw succeeded: %s %s", o, e)
	}
}

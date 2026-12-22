package localapi

import (
	"encoding/json"
	"errors"
	"net"
	"strings"
	"testing"
	"time"

	spec "meshvpn.local/spec/localapi"
)

func TestAuthPolicy(t *testing.T) {
	var zero AuthPolicy
	if zero.AuthorizeConnect(Peer{UID: 0, GID: 0}) {
		t.Fatal("zero policy must deny root")
	}

	p := AuthPolicy{
		AllowRoot:   true,
		AllowedGIDs: []uint32{1000},
		LookupGroups: func(uid uint32) ([]uint32, error) {
			switch uid {
			case 500:
				return []uint32{1000, 1001}, nil
			case 501:
				return nil, errors.New("lookup failed")
			default:
				return []uint32{2000}, nil
			}
		},
	}

	if !p.AuthorizeConnect(Peer{UID: 0, GID: 0}) {
		t.Fatal("root should be allowed")
	}
	if !p.AuthorizeConnect(Peer{UID: 42, GID: 1000}) {
		t.Fatal("primary allowed gid should be allowed")
	}
	if !p.AuthorizeConnect(Peer{UID: 500, GID: 9999}) {
		t.Fatal("supplementary allowed gid should be allowed")
	}
	if p.AuthorizeConnect(Peer{UID: 501, GID: 9999}) {
		t.Fatal("group lookup failure must fail closed")
	}
	if p.AuthorizeConnect(Peer{UID: 502, GID: 9999}) {
		t.Fatal("unlisted uid/gid must be denied")
	}
	if p.AuthorizeConnect(Peer{UID: ^uint32(0), GID: 1000}) {
		t.Fatal("invalid sentinel uid must be denied")
	}
	if p.AuthorizeConnect(Peer{UID: 500, GID: ^uint32(0)}) {
		t.Fatal("invalid sentinel gid must be denied")
	}

	// Default policy grants all five commands to authorized peers.
	for _, cmd := range []string{spec.CmdStatus, spec.CmdConnect, spec.CmdDisconnect, spec.CmdEvents, spec.CmdImport} {
		if !p.AuthorizeCommand(Peer{UID: 500, GID: 9999}, cmd) {
			t.Fatalf("default policy denied %s for authorized peer", cmd)
		}
	}

	// Elevated control tier restricts mutating commands while allowing status/events.
	tiered := AuthPolicy{
		AllowRoot:                 true,
		AllowedGIDs:               []uint32{1000},
		ControlGIDs:               []uint32{2000},
		RestrictControlToElevated: true,
	}
	uiPeer := Peer{UID: 100, GID: 1000}
	ctrlPeer := Peer{UID: 200, GID: 2000}
	rootPeer := Peer{UID: 0, GID: 0}

	if !tiered.AuthorizeCommand(uiPeer, spec.CmdStatus) || !tiered.AuthorizeCommand(uiPeer, spec.CmdEvents) {
		t.Fatal("ui peer should be allowed read commands")
	}
	for _, cmd := range []string{spec.CmdConnect, spec.CmdDisconnect, spec.CmdImport} {
		if tiered.AuthorizeCommand(uiPeer, cmd) {
			t.Fatalf("ui peer must be denied mutating command %s", cmd)
		}
		if !tiered.AuthorizeCommand(ctrlPeer, cmd) {
			t.Fatalf("control peer should be allowed mutating command %s", cmd)
		}
		if !tiered.AuthorizeCommand(rootPeer, cmd) {
			t.Fatalf("root peer should be allowed mutating command %s", cmd)
		}
	}
}

type pipeListener struct {
	ch     chan net.Conn
	closed chan struct{}
}

func newPipeListener() *pipeListener {
	return &pipeListener{
		ch:     make(chan net.Conn, 32),
		closed: make(chan struct{}),
	}
}

func (l *pipeListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.ch:
		return c, nil
	case <-l.closed:
		return nil, net.ErrClosed
	}
}

func (l *pipeListener) Close() error {
	select {
	case <-l.closed:
	default:
		close(l.closed)
	}
	return nil
}

func (l *pipeListener) Addr() net.Addr { return &net.UnixAddr{Name: "pipe", Net: "unix"} }

func (l *pipeListener) dial() net.Conn {
	c1, c2 := net.Pipe()
	l.ch <- c2
	return c1
}

func startTestServer(t *testing.T, cfg Config) (*Server, *pipeListener) {
	t.Helper()
	ln := newPipeListener()
	if cfg.Peer == nil {
		cfg.Peer = func(net.Conn) (Peer, error) { return Peer{PID: 1, UID: 1000, GID: 1000}, nil }
	}
	if cfg.Status == nil {
		cfg.Status = func() spec.StatusReport {
			return spec.StatusReport{
				State:   spec.StateStopped,
				Running: false,
			}
		}
	}
	if cfg.FrameTimeout == 0 {
		cfg.FrameTimeout = 500 * time.Millisecond
	}
	srv, err := NewServer(ln, cfg)
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = srv.Serve()
	}()
	t.Cleanup(func() {
		_ = srv.Close()
		<-done
	})
	return srv, ln
}

func exchange(t *testing.T, conn net.Conn, rawReq string) (spec.Response, []byte) {
	t.Helper()
	if err := conn.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatalf("SetDeadline: %v", err)
	}
	if err := spec.WriteFrame(conn, []byte(rawReq), spec.MaxBundleRequestBytes); err != nil {
		t.Fatalf("WriteFrame: %v", err)
	}
	rawResp, err := spec.ReadFrame(conn, spec.MaxAgentFrameBytes)
	if err != nil {
		t.Fatalf("ReadFrame: %v", err)
	}
	if err := spec.AuditAgentMessage(rawResp); err != nil {
		t.Fatalf("AuditAgentMessage failed on %s: %v", rawResp, err)
	}
	resp, err := spec.DecodeResponse(rawResp)
	if err != nil {
		t.Fatalf("DecodeResponse failed on %s: %v", rawResp, err)
	}
	return resp, rawResp
}

func TestServerCommandsAndAudit(t *testing.T) {
	ts := "2026-12-23T00:00:00Z"
	_, ln := startTestServer(t, Config{
		Auth: AuthPolicy{AllowedGIDs: []uint32{1000}},
		Status: func() spec.StatusReport {
			return spec.StatusReport{
				State:     spec.StateConnected,
				Mode:      spec.ModeTun,
				PID:       1234,
				Running:   true,
				StartedAt: &ts,
				// UpdatedAt and BundleSoftExpiryAt intentionally nil.
				UptimeSeconds: 10,
				Server:        "entry-a",
				Transport:     "vless-reality",
				LastError:     "dial failed 192.0.2.10:443", // must be redacted by audit
				Warning:       "check https://example.invalid/x",
			}
		},
	})

	conn := ln.dial()
	defer func() { _ = conn.Close() }()

	// status
	resp, raw := exchange(t, conn, `{"v":1,"id":"s1","cmd":"status"}`)
	if !resp.OK {
		t.Fatalf("status error: %+v", resp.Error)
	}
	if strings.Contains(string(raw), "updated_at") || strings.Contains(string(raw), "bundle_soft_expiry_at") {
		t.Fatalf("unset timestamps must be omitted: %s", raw)
	}
	if strings.Contains(string(raw), "192.0.2.10") || strings.Contains(string(raw), "https://") {
		t.Fatalf("sensitive text leaked in status: %s", raw)
	}
	st, err := spec.DecodeStatusReport(resp.Result)
	if err != nil {
		t.Fatalf("DecodeStatusReport: %v", err)
	}
	if st.APIMin == nil || *st.APIMin != 1 || st.APIMax == nil || *st.APIMax != 1 {
		t.Fatalf("expected api_min=1, api_max=1, got %v/%v", st.APIMin, st.APIMax)
	}
	if st.LastError != "error details redacted" || st.Warning != "warning details redacted" {
		t.Fatalf("expected redacted status fields, got last_error=%q warning=%q", st.LastError, st.Warning)
	}

	// Unsupported commands return well-formed `unsupported` error.
	for _, tc := range []struct {
		id  string
		req string
	}{
		{"c1", `{"v":1,"id":"c1","cmd":"connect","params":{}}`},
		{"d1", `{"v":1,"id":"d1","cmd":"disconnect","params":{}}`},
		{"e1", `{"v":1,"id":"e1","cmd":"events","params":{}}`},
		{"i1", `{"v":1,"id":"i1","cmd":"import","params":{"kind":"invite","payload":"meshvpn-invite:abc","replace":false}}`},
	} {
		r, _ := exchange(t, conn, tc.req)
		if r.OK || r.ID != tc.id || r.Error == nil || r.Error.Code != spec.ErrUnsupported || r.Error.Retryable {
			t.Fatalf("%s: unexpected response %+v", tc.id, r)
		}
	}

	// ADR-0039 §12 D3: import with replace: true returns unauthorized.
	r, _ := exchange(t, conn, `{"v":1,"id":"i2","cmd":"import","params":{"kind":"invite","payload":"meshvpn-invite:abc","replace":true}}`)
	if r.OK || r.Error == nil || r.Error.Code != spec.ErrUnauthorized {
		t.Fatalf("expected unauthorized for replace=true, got %+v", r)
	}
}

func TestServerAuthorizationTiers(t *testing.T) {
	_, ln := startTestServer(t, Config{
		Auth: AuthPolicy{
			AllowRoot:                 true,
			AllowedGIDs:               []uint32{1000},
			ControlGIDs:               []uint32{2000},
			RestrictControlToElevated: true,
		},
	})
	conn := ln.dial()
	defer func() { _ = conn.Close() }()

	if r, _ := exchange(t, conn, `{"v":1,"id":"r1","cmd":"status"}`); !r.OK {
		t.Fatalf("status should succeed for UI group: %+v", r.Error)
	}
	for _, cmd := range []string{
		`{"v":1,"id":"m1","cmd":"connect"}`,
		`{"v":1,"id":"m2","cmd":"disconnect"}`,
		`{"v":1,"id":"m3","cmd":"import","params":{"kind":"invite","payload":"meshvpn-invite:x"}}`,
	} {
		r, _ := exchange(t, conn, cmd)
		if r.OK || r.Error == nil || r.Error.Code != spec.ErrUnauthorized {
			t.Fatalf("expected unauthorized for %s, got %+v", cmd, r)
		}
	}
}

func TestServerUnauthorizedAndPeerErrorCloseImmediately(t *testing.T) {
	t.Run("unauthorized peer", func(t *testing.T) {
		_, ln := startTestServer(t, Config{Auth: AuthPolicy{}})
		conn := ln.dial()
		defer func() { _ = conn.Close() }()
		_ = conn.SetReadDeadline(time.Now().Add(time.Second))
		buf := make([]byte, 1)
		if _, err := conn.Read(buf); err == nil {
			t.Fatal("expected unauthorized peer to be closed immediately")
		}
	})

	t.Run("peer cred error", func(t *testing.T) {
		_, ln := startTestServer(t, Config{
			Peer: func(net.Conn) (Peer, error) { return Peer{}, errors.New("SO_PEERCRED failed") },
			Auth: AuthPolicy{AllowRoot: true, AllowedGIDs: []uint32{1000}},
		})
		conn := ln.dial()
		defer func() { _ = conn.Close() }()
		_ = conn.SetReadDeadline(time.Now().Add(time.Second))
		buf := make([]byte, 1)
		if _, err := conn.Read(buf); err == nil {
			t.Fatal("expected failed peer auth to close immediately")
		}
	})
}

func TestServerProtocolAndDecodeErrors(t *testing.T) {
	auth := AuthPolicy{AllowedGIDs: []uint32{1000}}

	t.Run("unsupported version", func(t *testing.T) {
		_, ln := startTestServer(t, Config{Auth: auth})
		conn := ln.dial()
		defer func() { _ = conn.Close() }()
		r, _ := exchange(t, conn, `{"v":2,"id":"v1","cmd":"status"}`)
		if r.OK || r.ID != "v1" || r.Error == nil || r.Error.Code != spec.ErrUnsupportedVersion {
			t.Fatalf("expected unsupported_version, got %+v", r)
		}
		if r.Error.Details["min_v"] != json.Number("1") || r.Error.Details["max_v"] != json.Number("1") {
			t.Fatalf("unexpected details: %+v", r.Error.Details)
		}
	})

	t.Run("unknown command does not reflect input", func(t *testing.T) {
		_, ln := startTestServer(t, Config{Auth: auth})
		conn := ln.dial()
		defer func() { _ = conn.Close() }()
		r, raw := exchange(t, conn, `{"v":1,"id":"u1","cmd":"http://192.0.2.1/secret"}`)
		if r.OK || r.Error == nil || r.Error.Code != spec.ErrUnknownCommand {
			t.Fatalf("expected unknown_command, got %+v", r)
		}
		if strings.Contains(string(raw), "192.0.2.1") || strings.Contains(string(raw), "http://") {
			t.Fatalf("response reflected malicious cmd: %s", raw)
		}
	})

	t.Run("unknown field and invalid JSON", func(t *testing.T) {
		for _, body := range []string{
			`{"v":1,"id":"x1","cmd":"status","extra":1}`,
			`{"v":1,"id":"x2","cmd":"status","cmd":"connect"}`,
			`{"v":1,"id":"x3","cmd":"status"} trailing`,
			`[1,2,3]`,
		} {
			_, ln := startTestServer(t, Config{Auth: auth})
			conn := ln.dial()
			r, _ := exchange(t, conn, body)
			if r.OK || r.Error == nil || r.Error.Code != spec.ErrInvalidRequest {
				t.Fatalf("%s: expected invalid_request, got %+v", body, r)
			}
			_ = conn.Close()
		}
	})

	t.Run("oversized and zero frames drop connection", func(t *testing.T) {
		_, ln := startTestServer(t, Config{Auth: auth})

		// Zero-length frame header.
		c1 := ln.dial()
		_ = c1.SetDeadline(time.Now().Add(time.Second))
		if _, err := c1.Write([]byte{0, 0, 0, 0}); err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, 1)
		if _, err := c1.Read(buf); err == nil {
			t.Fatal("expected zero-length frame to close connection")
		}
		_ = c1.Close()

		// Declared length > 128 KiB default cap.
		c2 := ln.dial()
		_ = c2.SetDeadline(time.Now().Add(time.Second))
		if _, err := c2.Write([]byte{0x00, 0x03, 0x00, 0x00}); err != nil { // 196608 bytes
			t.Fatal(err)
		}
		if _, err := c2.Read(buf); err == nil {
			t.Fatal("expected oversized frame to close connection")
		}
		_ = c2.Close()

		// Invalid UTF-8 body.
		c3 := ln.dial()
		_ = c3.SetDeadline(time.Now().Add(time.Second))
		if _, err := c3.Write([]byte{0, 0, 0, 2, 0xff, 0xfe}); err != nil {
			t.Fatal(err)
		}
		if _, err := c3.Read(buf); err == nil {
			t.Fatal("expected invalid UTF-8 frame to close connection")
		}
		_ = c3.Close()
	})
}

func TestServerConnectionLimitAndReadDeadline(t *testing.T) {
	_, ln := startTestServer(t, Config{
		Auth:                 AuthPolicy{AllowedGIDs: []uint32{1000}},
		MaxConnections:       2,
		MaxConnectionsPerUID: 2,
		FrameTimeout:         150 * time.Millisecond,
	})

	c1 := ln.dial()
	c2 := ln.dial()
	defer func() { _ = c1.Close(); _ = c2.Close() }()

	// Give server accept loop a moment to admit c1 and c2.
	time.Sleep(30 * time.Millisecond)

	c3 := ln.dial()
	defer func() { _ = c3.Close() }()
	_ = c3.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
	buf := make([]byte, 1)
	if _, err := c3.Read(buf); err == nil {
		t.Fatal("expected 3rd concurrent connection to be rejected")
	}

	// Idle c1 should be dropped by read deadline.
	_ = c1.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := c1.Read(buf); err == nil {
		t.Fatal("expected idle connection to hit server read deadline")
	}

	// After c1 expires, a new connection succeeds.
	c4 := ln.dial()
	defer func() { _ = c4.Close() }()
	if r, _ := exchange(t, c4, `{"v":1,"id":"ok1","cmd":"status"}`); !r.OK {
		t.Fatalf("expected new connection after slot freed, got %+v", r)
	}
}

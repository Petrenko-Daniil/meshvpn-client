package localapi

import (
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	spec "meshvpn.local/spec/localapi"
)

const statusReq = `{"v":1,"id":"s","cmd":"status"}`

// uidPeers hands out the peer identities in the order of the dials.
func uidPeers(uids ...uint32) PeerFunc {
	var n atomic.Int32
	return func(net.Conn) (Peer, error) {
		uid := uids[int(n.Add(1))-1]
		return Peer{UID: uid, GID: 1000}, nil
	}
}

func wantClosed(t *testing.T, conn net.Conn) {
	t.Helper()
	if err := conn.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		return // already closed
	}
	_, err := conn.Read(make([]byte, 1))
	var ne net.Error
	if err == nil || (errors.As(err, &ne) && ne.Timeout()) {
		t.Fatalf("expected the server to close the connection, got %v", err)
	}
}

func TestServerPerUIDConnectionLimit(t *testing.T) {
	_, ln := startTestServer(t, Config{
		Peer:                 uidPeers(1000, 1000, 1000, 1001, 0, 0, 0),
		Auth:                 AuthPolicy{AllowRoot: true, AllowedGIDs: []uint32{1000}},
		MaxConnections:       8,
		MaxConnectionsPerUID: 2,
		FrameTimeout:         5 * time.Second,
	})
	dial := func() net.Conn {
		c := ln.dial()
		t.Cleanup(func() { _ = c.Close() })
		return c
	}
	first, _ := dial(), dial()
	wantClosed(t, dial()) // third of uid 1000
	// Another user and root are not affected by it.
	for _, c := range []net.Conn{dial(), dial(), dial(), dial()} {
		if r, _ := exchange(t, c, statusReq); !r.OK {
			t.Fatalf("status: %+v", r.Error)
		}
	}
	if r, _ := exchange(t, first, statusReq); !r.OK {
		t.Fatalf("status: %+v", r.Error)
	}
}

func TestServerCloseDoesNotWaitForStuckHandler(t *testing.T) {
	entered, release := make(chan struct{}), make(chan struct{})
	srv, ln := startTestServer(t, Config{
		Auth: AuthPolicy{AllowedGIDs: []uint32{1000}},
		Status: func() spec.StatusReport {
			close(entered)
			<-release
			return spec.StatusReport{State: spec.StateStopped}
		},
	})
	t.Cleanup(func() { close(release) }) // runs before the server's cleanup
	conn := ln.dial()
	defer func() { _ = conn.Close() }()
	if err := spec.WriteFrame(conn, []byte(statusReq), spec.DefaultMaxRequestBytes); err != nil {
		t.Fatal(err)
	}
	<-entered

	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = srv.Close()
	}()
	select {
	case <-done:
	case <-time.After(closeGrace + 3*time.Second):
		t.Fatal("Close blocked on a stuck handler")
	}
}

func TestServerHandlerPanicIsContained(t *testing.T) {
	var calls atomic.Int32
	_, ln := startTestServer(t, Config{
		Auth: AuthPolicy{AllowedGIDs: []uint32{1000}},
		Status: func() spec.StatusReport {
			if calls.Add(1) == 1 {
				panic("boom")
			}
			return spec.StatusReport{State: spec.StateStopped}
		},
	})
	c1 := ln.dial()
	defer func() { _ = c1.Close() }()
	if err := spec.WriteFrame(c1, []byte(statusReq), spec.DefaultMaxRequestBytes); err != nil {
		t.Fatal(err)
	}
	wantClosed(t, c1)
	c2 := ln.dial()
	defer func() { _ = c2.Close() }()
	if r, _ := exchange(t, c2, statusReq); !r.OK {
		t.Fatalf("status after panic: %+v", r.Error)
	}
}

type flakyListener struct {
	*pipeListener
	once sync.Once
}

func (l *flakyListener) Accept() (net.Conn, error) {
	var err error
	l.once.Do(func() { err = &net.OpError{Op: "accept", Err: syscall.EMFILE} })
	if err != nil {
		return nil, err
	}
	return l.pipeListener.Accept()
}

func TestServeSurvivesTransientAcceptError(t *testing.T) {
	ln := &flakyListener{pipeListener: newPipeListener()}
	srv, err := NewServer(ln, Config{
		Peer:   func(net.Conn) (Peer, error) { return Peer{UID: 1000, GID: 1000}, nil },
		Auth:   AuthPolicy{AllowedGIDs: []uint32{1000}},
		Status: func() spec.StatusReport { return spec.StatusReport{State: spec.StateStopped} },
	})
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- srv.Serve() }()
	conn := ln.dial()
	defer func() { _ = conn.Close() }()
	if r, _ := exchange(t, conn, statusReq); !r.OK {
		t.Fatalf("status: %+v", r.Error)
	}
	if err := srv.Close(); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatalf("Serve: %v", err)
	}
}

func TestServerReadsUserDatabaseOncePerConnection(t *testing.T) {
	var lookups atomic.Int32
	_, ln := startTestServer(t, Config{
		Peer: func(net.Conn) (Peer, error) { return Peer{UID: 1000, GID: 5}, nil },
		Auth: AuthPolicy{
			AllowedGIDs: []uint32{1000},
			LookupGroups: func(uint32) ([]uint32, error) {
				lookups.Add(1)
				return []uint32{1000}, nil
			},
		},
	})
	conn := ln.dial()
	defer func() { _ = conn.Close() }()
	for range 5 {
		if r, _ := exchange(t, conn, statusReq); !r.OK {
			t.Fatalf("status: %+v", r.Error)
		}
	}
	if n := lookups.Load(); n != 1 {
		t.Fatalf("group lookups = %d, want 1", n)
	}
}

func TestSanitizeStatusReportBlanksAddressIdentifiers(t *testing.T) {
	got := SanitizeStatusReport(spec.StatusReport{
		State:     spec.StateConnected,
		PathID:    "p@192.0.2.7",
		Server:    "192.0.2.7",
		Exit:      "2001:db8::1",
		Transport: "vless-reality",
	})
	if got.PathID != "" || got.Server != "" || got.Exit != "" || got.Transport != "vless-reality" {
		t.Fatalf("unexpected identifiers: %+v", got)
	}
}

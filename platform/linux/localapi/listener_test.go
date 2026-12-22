//go:build linux

package localapi_test

import (
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	agentapi "meshvpn.local/client/localapi"
	linuxlocalapi "meshvpn.local/client/platform/linux/localapi"
	spec "meshvpn.local/spec/localapi"
)

func testSocketConfig(t *testing.T) (dir, sock string, cfg linuxlocalapi.Config) {
	t.Helper()
	dir = filepath.Join(t.TempDir(), "ipc")
	sock = filepath.Join(dir, "agent.sock")
	cfg = linuxlocalapi.Config{
		Path:             sock,
		DirMode:          linuxlocalapi.DefaultDirMode,
		SocketMode:       linuxlocalapi.DefaultSocketMode,
		RequireRootOwner: false,
	}
	return dir, sock, cfg
}

func TestListenPermissionsAndPeerCred(t *testing.T) {
	dir, sock, cfg := testSocketConfig(t)
	ln, err := linuxlocalapi.Listen(cfg)
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	defer func() { _ = ln.Close() }()

	dirInfo, err := os.Lstat(dir)
	if err != nil {
		t.Fatalf("stat dir: %v", err)
	}
	if got := dirInfo.Mode().Perm(); got != 0o750 {
		t.Fatalf("dir mode = %#o, want 0750", got)
	}
	sockInfo, err := os.Lstat(sock)
	if err != nil {
		t.Fatalf("stat sock: %v", err)
	}
	if sockInfo.Mode()&os.ModeSocket == 0 {
		t.Fatalf("expected socket file, got mode %v", sockInfo.Mode())
	}
	if got := sockInfo.Mode().Perm(); got != 0o660 {
		t.Fatalf("socket mode = %#o, want 0660", got)
	}

	accepted := make(chan linuxlocalapi.Cred, 1)
	errCh := make(chan error, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			errCh <- err
			return
		}
		defer func() { _ = conn.Close() }()
		cred, err := linuxlocalapi.PeerCred(conn)
		if err != nil {
			errCh <- err
			return
		}
		accepted <- cred
	}()

	c, err := net.DialTimeout("unix", sock, time.Second)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer func() { _ = c.Close() }()

	select {
	case err := <-errCh:
		t.Fatalf("server error: %v", err)
	case cred := <-accepted:
		if int(cred.PID) != os.Getpid() {
			t.Fatalf("cred.PID = %d, want %d", cred.PID, os.Getpid())
		}
		if int(cred.UID) != os.Geteuid() {
			t.Fatalf("cred.UID = %d, want %d", cred.UID, os.Geteuid())
		}
		if int(cred.GID) != os.Getegid() {
			t.Fatalf("cred.GID = %d, want %d", cred.GID, os.Getegid())
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for PeerCred")
	}

	// Non-Unix connections fail closed.
	p1, p2 := net.Pipe()
	defer func() { _ = p1.Close(); _ = p2.Close() }()
	if _, err := linuxlocalapi.PeerCred(p1); err == nil {
		t.Fatal("expected PeerCred to reject non-Unix connection")
	}
}

func TestListenRefusesSymlinksAndNonSockets(t *testing.T) {
	t.Run("symlink socket path", func(t *testing.T) {
		dir, sock, cfg := testSocketConfig(t)
		if err := os.Mkdir(dir, 0o750); err != nil {
			t.Fatal(err)
		}
		target := filepath.Join(t.TempDir(), "target")
		if err := os.WriteFile(target, []byte("keep"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, sock); err != nil {
			t.Fatal(err)
		}
		if _, err := linuxlocalapi.Listen(cfg); err == nil {
			t.Fatal("expected Listen to refuse symlink at socket path")
		}
		if b, err := os.ReadFile(target); err != nil || string(b) != "keep" { //nolint:gosec // test temp file
			t.Fatalf("symlink target modified: %q %v", b, err)
		}
	})

	t.Run("symlink parent directory", func(t *testing.T) {
		realDir := filepath.Join(t.TempDir(), "real")
		if err := os.Mkdir(realDir, 0o750); err != nil {
			t.Fatal(err)
		}
		linkDir := filepath.Join(t.TempDir(), "link")
		if err := os.Symlink(realDir, linkDir); err != nil {
			t.Fatal(err)
		}
		_, err := linuxlocalapi.Listen(linuxlocalapi.Config{
			Path:             filepath.Join(linkDir, "agent.sock"),
			RequireRootOwner: false,
		})
		if err == nil {
			t.Fatal("expected Listen to refuse symlink parent directory")
		}
	})

	t.Run("regular file at socket path", func(t *testing.T) {
		dir, sock, cfg := testSocketConfig(t)
		if err := os.Mkdir(dir, 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(sock, []byte("keep"), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := linuxlocalapi.Listen(cfg); err == nil {
			t.Fatal("expected Listen to refuse regular file at socket path")
		}
		if b, err := os.ReadFile(sock); err != nil || string(b) != "keep" { //nolint:gosec // test temp file
			t.Fatalf("regular file modified: %q %v", b, err)
		}
	})
}

func TestListenStaleAndActiveSockets(t *testing.T) {
	_, sock, cfg := testSocketConfig(t)
	ln1, err := linuxlocalapi.Listen(cfg)
	if err != nil {
		t.Fatalf("first Listen: %v", err)
	}

	// Active socket must be refused.
	if _, err := linuxlocalapi.Listen(cfg); err == nil {
		_ = ln1.Close()
		t.Fatal("expected Listen to refuse active socket")
	}
	if err := ln1.Close(); err != nil {
		t.Fatalf("close ln1: %v", err)
	}

	// Create a stale socket (bound then closed without unlink).
	rawLn, err := net.ListenUnix("unix", &net.UnixAddr{Name: sock, Net: "unix"})
	if err != nil {
		t.Fatalf("raw listen: %v", err)
	}
	rawLn.SetUnlinkOnClose(false)
	_ = rawLn.Close()

	ln2, err := linuxlocalapi.Listen(cfg)
	if err != nil {
		t.Fatalf("Listen over stale socket: %v", err)
	}
	if err := ln2.Close(); err != nil {
		t.Fatalf("close ln2: %v", err)
	}
	if _, err := os.Lstat(sock); !os.IsNotExist(err) {
		t.Fatalf("expected socket to be unlinked on Close, got err=%v", err)
	}
}

func TestListenConfigValidation(t *testing.T) {
	_, _, cfg := testSocketConfig(t)

	badDir := cfg
	badDir.DirMode = 0o770
	if _, err := linuxlocalapi.Listen(badDir); err == nil {
		t.Fatal("expected group-writable DirMode to be rejected")
	}

	badSock := cfg
	badSock.SocketMode = 0o664
	if _, err := linuxlocalapi.Listen(badSock); err == nil {
		t.Fatal("expected world-readable SocketMode to be rejected")
	}

	tooLong := cfg
	tooLong.Path = filepath.Join(t.TempDir(), strings.Repeat("a", 120)+".sock")
	if _, err := linuxlocalapi.Listen(tooLong); err == nil {
		t.Fatal("expected oversized socket path to be rejected")
	}

	if os.Geteuid() != 0 {
		rootReq := cfg
		rootReq.RequireRootOwner = true
		if _, err := linuxlocalapi.Listen(rootReq); err == nil {
			t.Fatal("expected RequireRootOwner to fail when running non-root")
		}
	}
}

func TestCloseDoesNotUnlinkReplacedFile(t *testing.T) {
	_, sock, cfg := testSocketConfig(t)
	ln, err := linuxlocalapi.Listen(cfg)
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	if err := os.Remove(sock); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(sock, []byte("replaced"), 0o600); err != nil {
		t.Fatal(err)
	}
	_ = ln.Close()
	b, err := os.ReadFile(sock) //nolint:gosec // test temp file
	if err != nil || string(b) != "replaced" {
		t.Fatalf("replaced file was removed or modified: %q %v", b, err)
	}
}

func TestEndToEndUnixSocketServer(t *testing.T) {
	_, sock, cfg := testSocketConfig(t)
	ln, err := linuxlocalapi.Listen(cfg)
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	uid := uint32(os.Geteuid()) // #nosec G115 -- non-negative uid in test
	srv, err := agentapi.NewServer(ln, agentapi.Config{
		Peer: func(c net.Conn) (agentapi.Peer, error) {
			cred, err := linuxlocalapi.PeerCred(c)
			if err != nil {
				return agentapi.Peer{}, err
			}
			return agentapi.Peer{PID: cred.PID, UID: cred.UID, GID: cred.GID}, nil
		},
		Auth: agentapi.AuthPolicy{
			AllowedUIDs: []uint32{uid},
		},
		Status: func() spec.StatusReport {
			return spec.StatusReport{
				State:   spec.StateConnected,
				Mode:    spec.ModeTun,
				Running: true,
				Server:  "node-1",
			}
		},
		FrameTimeout: 2 * time.Second,
	})
	if err != nil {
		_ = ln.Close()
		t.Fatalf("NewServer: %v", err)
	}
	done := make(chan error, 1)
	go func() { done <- srv.Serve() }()
	defer func() {
		_ = srv.Close()
		if err := <-done; err != nil {
			t.Errorf("Serve: %v", err)
		}
	}()

	conn, err := net.DialTimeout("unix", sock, time.Second)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer func() { _ = conn.Close() }()

	sendAndRead := func(req string) spec.Response {
		t.Helper()
		if err := spec.WriteFrame(conn, []byte(req), spec.DefaultMaxRequestBytes); err != nil {
			t.Fatalf("WriteFrame: %v", err)
		}
		raw, err := spec.ReadFrame(conn, spec.MaxAgentFrameBytes)
		if err != nil {
			t.Fatalf("ReadFrame: %v", err)
		}
		if err := spec.AuditAgentMessage(raw); err != nil {
			t.Fatalf("AuditAgentMessage(%s): %v", raw, err)
		}
		resp, err := spec.DecodeResponse(raw)
		if err != nil {
			t.Fatalf("DecodeResponse(%s): %v", raw, err)
		}
		return resp
	}

	resp := sendAndRead(`{"v":1,"id":"req-1","cmd":"status","params":{}}`)
	if !resp.OK {
		t.Fatalf("status failed: %+v", resp.Error)
	}
	if strings.Contains(string(resp.Result), "started_at") || strings.Contains(string(resp.Result), "updated_at") {
		t.Fatalf("unset timestamps must be omitted: %s", resp.Result)
	}
	var st spec.StatusReport
	if err := json.Unmarshal(resp.Result, &st); err != nil {
		t.Fatalf("unmarshal status: %v", err)
	}
	if st.State != spec.StateConnected || st.Server != "node-1" {
		t.Fatalf("unexpected status: %+v", st)
	}

	resp2 := sendAndRead(`{"v":1,"id":"req-2","cmd":"connect","params":{}}`)
	if resp2.OK || resp2.Error == nil || resp2.Error.Code != spec.ErrUnsupported {
		t.Fatalf("expected unsupported error, got %+v", resp2)
	}
}

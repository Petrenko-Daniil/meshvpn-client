//go:build windows

package localapi

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/windows"

	agentapi "meshvpn.local/client/localapi"
	spec "meshvpn.local/spec/localapi"
)

var pipeSeq atomic.Int32

func testPipe() string {
	return fmt.Sprintf(`\\.\pipe\meshvpn-agent-test-%d-%d`, os.Getpid(), pipeSeq.Add(1))
}

// listen skips the test when the process may not set Administrators as owner.
func listen(t *testing.T, path string) *Listener {
	t.Helper()
	ln, err := Listen(Config{Path: path, HandshakeTimeout: 2 * time.Second})
	if errors.Is(err, windows.ERROR_INVALID_OWNER) {
		t.Skip("needs an elevated process")
	}
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	return ln
}

// dial opens the pipe with the access an operator has.
func dial(t *testing.T, path string) (windows.Handle, *os.File) {
	t.Helper()
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		h, err := windows.CreateFile(name, windows.FILE_GENERIC_READ|windows.FILE_WRITE_DATA, 0, nil,
			windows.OPEN_EXISTING,
			windows.FILE_FLAG_OVERLAPPED|windows.SECURITY_SQOS_PRESENT|windows.SECURITY_IDENTIFICATION, 0)
		if err == nil {
			f := os.NewFile(uintptr(h), path)
			t.Cleanup(func() { _ = f.Close() })
			_ = f.SetDeadline(time.Now().Add(10 * time.Second))
			return h, f
		}
		if !errors.Is(err, windows.ERROR_PIPE_BUSY) || time.Now().After(deadline) {
			t.Fatalf("open pipe: %v", err)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func serve(t *testing.T, ln *Listener) {
	t.Helper()
	srv, err := agentapi.NewServer(ln, agentapi.Config{
		Peer:   PeerOf,
		Auth:   AuthPolicy(),
		Status: func() spec.StatusReport { return spec.StatusReport{State: spec.StateStopped} },
	})
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- srv.Serve() }()
	t.Cleanup(func() {
		_ = srv.Close()
		if err := <-done; err != nil {
			t.Errorf("Serve: %v", err)
		}
	})
}

func roundTrip(t *testing.T, f *os.File, id, cmd string) []byte {
	t.Helper()
	req := fmt.Appendf(nil, `{"v":1,"id":%q,"cmd":%q}`, id, cmd)
	var frame bytes.Buffer
	if err := spec.WriteFrame(&frame, req, spec.DefaultMaxRequestBytes); err != nil {
		t.Fatal(err)
	}
	if _, err := f.Write(frame.Bytes()); err != nil {
		t.Fatal(err)
	}
	body, err := spec.ReadFrame(f, spec.MaxAgentFrameBytes)
	if err != nil {
		t.Fatal(err)
	}
	var resp spec.Response
	if err := json.Unmarshal(body, &resp); err != nil {
		t.Fatal(err)
	}
	if !resp.OK || resp.ID != id {
		t.Fatalf("response = %s", body)
	}
	return body
}

func TestPipeServesStatusAndEvents(t *testing.T) {
	path := testPipe()
	serve(t, listen(t, path))

	_, f := dial(t, path)
	roundTrip(t, f, "a", spec.CmdStatus)
	roundTrip(t, f, "b", spec.CmdStatus)

	// A subscription reads and writes the same pipe concurrently.
	_, events := dial(t, path)
	roundTrip(t, events, "sub", spec.CmdEvents)
	roundTrip(t, f, "c", spec.CmdStatus)
}

func TestPipeNameCannotBeTakenTwice(t *testing.T) {
	path := testPipe()
	serve(t, listen(t, path))
	if second, err := Listen(Config{Path: path}); err == nil {
		_ = second.Close()
		t.Fatal("second listener claimed the same name")
	}
	// The name stays claimed after clients come and go.
	for range 3 {
		_, f := dial(t, path)
		_ = f.Close()
	}
	_, f := dial(t, path)
	roundTrip(t, f, "a", spec.CmdStatus)
	if second, err := Listen(Config{Path: path}); err == nil {
		_ = second.Close()
		t.Fatal("name became free while the listener was open")
	}
}

func TestPipeSecurityDescriptor(t *testing.T) {
	path := testPipe()
	serve(t, listen(t, path))
	h, f := dial(t, path)
	roundTrip(t, f, "a", spec.CmdStatus)

	sd, err := windows.GetSecurityInfo(h, windows.SE_KERNEL_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	got := sd.String()
	for _, want := range []string{"O:BA", "D:P", ";;;SY)", ";;;BA)"} {
		if !strings.Contains(got, want) {
			t.Errorf("descriptor %q lacks %q", got, want)
		}
	}
	if strings.Count(got, "(") != 2 {
		t.Errorf("descriptor %q has unexpected entries", got)
	}
}

func TestPipeCloseReleasesNameAndUnblocksAccept(t *testing.T) {
	path := testPipe()
	ln := listen(t, path)
	errc := make(chan error, 1)
	go func() {
		_, err := ln.Accept()
		errc <- err
	}()
	// A client that never sends anything must not delay Close.
	_, silent := dial(t, path)
	if err := ln.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-errc:
		if !errors.Is(err, net.ErrClosed) {
			t.Fatalf("Accept = %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Accept did not return")
	}
	_ = silent.Close()
	again := listen(t, path)
	_ = again.Close()
}

func TestOperatorRecordRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), OperatorSIDFile)
	if sid, err := ReadOperatorSID(path); err != nil || sid != "" {
		t.Fatalf("missing record = %q, %v", sid, err)
	}
	err := WriteOperatorSID(path, testOperator)
	if errors.Is(err, windows.ERROR_INVALID_OWNER) {
		t.Skip("needs an elevated process")
	}
	if err != nil {
		t.Fatal(err)
	}
	if sid, err := ReadOperatorSID(path); err != nil || sid != testOperator {
		t.Fatalf("record = %q, %v", sid, err)
	}
}

package localapi

import (
	"errors"
	"fmt"
	"sync/atomic"
	"testing"
	"time"

	spec "meshvpn.local/spec/localapi"
)

type fakeController struct {
	connectErr    error
	disconnectErr error
	connects      atomic.Int32
	disconnects   atomic.Int32
	commits       chan struct{}
}

func (f *fakeController) Connect() (spec.StatusReport, error) {
	f.connects.Add(1)
	return spec.StatusReport{State: spec.StateConnected, Running: true}, f.connectErr
}

func (f *fakeController) Disconnect() (spec.StatusReport, func(), error) {
	f.disconnects.Add(1)
	return spec.StatusReport{State: spec.StateStopping, Running: true},
		func() { f.commits <- struct{}{} }, f.disconnectErr
}

func newFakeController() *fakeController {
	return &fakeController{commits: make(chan struct{}, 8)}
}

func TestServerControlCommands(t *testing.T) {
	ctl := newFakeController()
	_, ln := startTestServer(t, Config{Auth: AuthPolicy{AllowedGIDs: []uint32{1000}}, Control: ctl})
	conn := ln.dial()
	defer func() { _ = conn.Close() }()

	r, _ := exchange(t, conn, `{"v":1,"id":"c1","cmd":"connect","params":{}}`)
	if !r.OK || r.ID != "c1" {
		t.Fatalf("connect: %+v", r)
	}
	res, err := spec.DecodeConnectResult(r.Result)
	if err != nil || !res.Accepted || res.Status.State != spec.StateConnected {
		t.Fatalf("connect result %+v, err %v", res, err)
	}
	if len(ctl.commits) != 0 {
		t.Fatal("connect must not commit a disconnect")
	}

	r, _ = exchange(t, conn, `{"v":1,"id":"d1","cmd":"disconnect"}`)
	if !r.OK || r.ID != "d1" {
		t.Fatalf("disconnect: %+v", r)
	}
	dres, err := spec.DecodeDisconnectResult(r.Result)
	if err != nil || !dres.Accepted || dres.Status.State != spec.StateStopping {
		t.Fatalf("disconnect result %+v, err %v", dres, err)
	}
	select {
	case <-ctl.commits:
	case <-time.After(5 * time.Second):
		t.Fatal("accepted disconnect was not committed")
	}
}

func TestServerControlErrors(t *testing.T) {
	for _, tc := range []struct {
		err       error
		code      string
		retryable bool
	}{
		{ErrBusy, spec.ErrBusy, true},
		{fmt.Errorf("wrapped: %w", ErrNotEnrolled), spec.ErrNotEnrolled, false},
		{ErrUnsupported, spec.ErrUnsupported, false},
		{errors.New("open /var/lib/meshvpn/x: denied"), spec.ErrInternalError, true},
	} {
		ctl := newFakeController()
		ctl.connectErr, ctl.disconnectErr = tc.err, tc.err
		_, ln := startTestServer(t, Config{Auth: AuthPolicy{AllowedGIDs: []uint32{1000}}, Control: ctl})
		conn := ln.dial()
		for _, cmd := range []string{spec.CmdConnect, spec.CmdDisconnect} {
			r, _ := exchange(t, conn, `{"v":1,"id":"e1","cmd":"`+cmd+`"}`)
			if r.OK || r.Error == nil || r.Error.Code != tc.code || r.Error.Retryable != tc.retryable {
				t.Fatalf("%s with %v: %+v", cmd, tc.err, r)
			}
		}
		// A further exchange proves the handler is past any commit.
		exchange(t, conn, `{"v":1,"id":"s1","cmd":"status"}`)
		if len(ctl.commits) != 0 {
			t.Fatalf("refused disconnect was committed (%v)", tc.err)
		}
		_ = conn.Close()
	}
}

// Nothing a caller sends may reach the controller unless it is a well-formed
// request from a peer allowed to run that command.
func TestServerControlRefusedBeforeController(t *testing.T) {
	ctl := newFakeController()
	_, ln := startTestServer(t, Config{
		Auth:    AuthPolicy{AllowedGIDs: []uint32{1000}, RestrictControlToElevated: true},
		Control: ctl,
	})
	conn := ln.dial()
	defer func() { _ = conn.Close() }()
	for _, cmd := range []string{spec.CmdConnect, spec.CmdDisconnect} {
		r, _ := exchange(t, conn, `{"v":1,"id":"u1","cmd":"`+cmd+`"}`)
		if r.OK || r.Error == nil || r.Error.Code != spec.ErrUnauthorized {
			t.Fatalf("%s: %+v", cmd, r)
		}
	}
	r, _ := exchange(t, conn, `{"v":1,"id":"p1","cmd":"disconnect","params":{"force":true}}`)
	if r.OK || r.Error == nil || r.Error.Code != spec.ErrInvalidRequest {
		t.Fatalf("unknown param: %+v", r)
	}
	if ctl.connects.Load() != 0 || ctl.disconnects.Load() != 0 {
		t.Fatal("controller was called for a refused request")
	}
}

func TestServerDisconnectNotCommittedWhenResponseUndelivered(t *testing.T) {
	ctl := newFakeController()
	srv, ln := startTestServer(t, Config{
		Auth:         AuthPolicy{AllowedGIDs: []uint32{1000}},
		Control:      ctl,
		FrameTimeout: 100 * time.Millisecond,
	})
	conn := ln.dial()
	defer func() { _ = conn.Close() }()
	// net.Pipe is unbuffered: never reading makes the response write fail.
	if err := spec.WriteFrame(conn, []byte(`{"v":1,"id":"d1","cmd":"disconnect"}`), spec.DefaultMaxRequestBytes); err != nil {
		t.Fatal(err)
	}
	time.Sleep(500 * time.Millisecond)
	_ = srv.Close()
	if ctl.disconnects.Load() != 1 || len(ctl.commits) != 0 {
		t.Fatalf("disconnects=%d commits=%d, want 1 and 0", ctl.disconnects.Load(), len(ctl.commits))
	}
}

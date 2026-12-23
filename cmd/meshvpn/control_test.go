package main

import (
	"context"
	"errors"
	"os"
	"syscall"
	"testing"
	"time"

	"meshvpn.local/client/localapi"
	spec "meshvpn.local/spec/localapi"
)

func testController(enrolled, fromBundle bool) *sessionController {
	return newSessionController(
		func() statusReport { return statusReport{State: statusConnected, Running: true} },
		func() bool { return enrolled },
		fromBundle,
	)
}

func TestSessionControllerConnect(t *testing.T) {
	for _, tc := range []struct {
		enrolled, fromBundle bool
		want                 error
	}{
		{true, true, nil},
		{false, true, localapi.ErrNotEnrolled},
		{false, false, localapi.ErrNotEnrolled},
		{true, false, localapi.ErrUnsupported},
	} {
		c := testController(tc.enrolled, tc.fromBundle)
		st, err := c.Connect()
		if !errors.Is(err, tc.want) {
			t.Errorf("enrolled=%v fromBundle=%v: err %v, want %v", tc.enrolled, tc.fromBundle, err, tc.want)
		}
		if err == nil && st.State != spec.StateConnected {
			t.Errorf("state %q", st.State)
		}
		if len(c.stop) != 0 {
			t.Error("connect requested a stop")
		}
	}
	c := testController(true, true)
	c.setStopping()
	if _, err := c.Connect(); !errors.Is(err, localapi.ErrBusy) {
		t.Fatalf("connect while stopping: %v", err)
	}
}

func TestSessionControllerDisconnect(t *testing.T) {
	c := testController(true, true)
	if _, commit, err := c.Disconnect(); !errors.Is(err, localapi.ErrBusy) || commit != nil {
		t.Fatalf("disconnect during startup: %v", err)
	}
	c.setReady()
	st, commit, err := c.Disconnect()
	if err != nil || st.State != spec.StateStopping {
		t.Fatalf("state %q, err %v", st.State, err)
	}
	if len(c.stop) != 0 {
		t.Fatal("stop requested before commit")
	}
	commit()
	commit()
	// Idempotent while stopping, and a second commit never blocks.
	_, again, err := c.Disconnect()
	if err != nil {
		t.Fatal(err)
	}
	again()
	if len(c.stop) != 1 || <-c.stop != sigDisconnect {
		t.Fatal("want exactly one stop request")
	}
}

func TestSessionControllerAfterDisconnect(t *testing.T) {
	// A --paths `up` may start the session it was configured with again.
	for _, tc := range []struct {
		enrolled, fromBundle bool
		want                 error
	}{
		{true, true, nil},
		{false, true, localapi.ErrNotEnrolled},
		{false, false, nil},
		{true, false, nil},
	} {
		c := testController(tc.enrolled, tc.fromBundle)
		c.setReady()
		c.setDisconnected()
		if _, err := c.Connect(); !errors.Is(err, tc.want) {
			t.Errorf("enrolled=%v fromBundle=%v: err %v, want %v", tc.enrolled, tc.fromBundle, err, tc.want)
		}
		if want := tc.want == nil; (len(c.connect) == 1) != want {
			t.Errorf("enrolled=%v fromBundle=%v: connect requested %v", tc.enrolled, tc.fromBundle, !want)
		}
	}

	c := testController(true, true)
	c.setReady()
	_, late, err := c.Disconnect()
	if err != nil {
		t.Fatal(err)
	}
	c.setDisconnected()
	for range 2 { // idempotent, and never blocks
		if st, err := c.Connect(); err != nil || st.State != spec.StateStarting {
			t.Fatalf("connect: %q %v", st.State, err)
		}
	}
	// A session coming up always ends with the kill switch in place.
	if _, _, err := c.Disconnect(); !errors.Is(err, localapi.ErrBusy) {
		t.Fatalf("disconnect while connecting: %v", err)
	}
	c.setReady()
	late()
	if len(c.stop) != 0 {
		t.Fatal("a late commit stopped the next session")
	}
}

func TestWaitIdle(t *testing.T) {
	prev := serviceStop
	defer func() { serviceStop = prev }()
	serviceStop = make(chan os.Signal, 1)
	sigs := &signalSet{stopCh: make(chan os.Signal, 1), hupCh: make(chan os.Signal, 1)}
	connect := make(chan struct{}, 1)

	sigs.hupCh <- syscall.SIGHUP
	connect <- struct{}{}
	if sig, reconnect := waitIdle(sigs, connect); !reconnect || sig != nil {
		t.Fatalf("got %v %v, want reconnect", sig, reconnect)
	}
	// A pending stop wins over a connect.
	for range 50 {
		connect <- struct{}{}
		serviceStop <- sigShutdown
		if sig, reconnect := waitIdle(sigs, connect); reconnect || sig != sigShutdown {
			t.Fatalf("got %v %v, want shutdown", sig, reconnect)
		}
		select {
		case <-connect:
		default:
		}
	}
}

func TestWaitForSignalSetDisconnect(t *testing.T) {
	wait := func(service os.Signal) os.Signal {
		prev := serviceStop
		defer func() { serviceStop = prev }()
		serviceStop = make(chan os.Signal, 1)
		sigs := &signalSet{apiStop: make(chan os.Signal, 1)}
		sigs.apiStop <- sigDisconnect
		if service != nil {
			serviceStop <- service
		}
		return waitForSignalSet(sigs, quietLog(), nil, "", nil, nil)
	}
	if got := wait(nil); got != sigDisconnect {
		t.Fatalf("got %v", got)
	}
	// A pending stop that keeps the kill switch wins over a disconnect.
	for range 50 {
		if got := wait(sigShutdown); got != sigShutdown {
			t.Fatalf("got %v, want shutdown", got)
		}
	}
}

func TestTeardownAfterDisconnect(t *testing.T) {
	prev := systemStoppingCheck
	defer func() { systemStoppingCheck = prev }()
	systemStoppingCheck = func(context.Context) bool { return false }
	if shouldKeepKillSwitchOnStop(context.Background(), sigDisconnect) {
		t.Fatal("a clean disconnect removes the kill switch")
	}
	if !unlockDespiteCleanupError(syscall.SIGTERM) || unlockDespiteCleanupError(sigDisconnect) {
		t.Fatal("only disconnect stays locked after a cleanup error")
	}

	ctxFn := func() (context.Context, context.CancelFunc) {
		return context.WithTimeout(context.Background(), time.Second)
	}
	boom := errors.New("boom")
	for _, tc := range []struct {
		name              string
		detach, shutdown  error
		wantErr, unlocked bool
	}{
		{"clean", nil, nil, false, true},
		{"detach fails", boom, nil, true, false},
		{"engine fails", nil, boom, true, false},
	} {
		sess := &disconnectSession{detachErr: tc.detach}
		removed := false
		err := teardownSession(ctxFn, sess, func() error { return tc.shutdown },
			func() error { removed = true; return nil }, false, unlockDespiteCleanupError(sigDisconnect), quietLog())
		if (err != nil) != tc.wantErr || sess.unlocked != tc.unlocked || removed != tc.unlocked {
			t.Errorf("%s: err %v, unlocked %v, boot removed %v", tc.name, err, sess.unlocked, removed)
		}
	}
}

type disconnectSession struct {
	detachErr error
	unlocked  bool
}

func (*disconnectSession) Lock(context.Context) error     { return nil }
func (*disconnectSession) Attach(context.Context) error   { return nil }
func (s *disconnectSession) Detach(context.Context) error { return s.detachErr }
func (s *disconnectSession) Unlock(context.Context) error { s.unlocked = true; return nil }

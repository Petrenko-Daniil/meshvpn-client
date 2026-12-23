package main

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net/netip"
	"reflect"
	"strings"
	"syscall"
	"testing"
)

type fakeSession struct {
	detachErr error
	unlockErr error
	calls     []string
}

func (f *fakeSession) Lock(context.Context) error { f.calls = append(f.calls, "lock"); return nil }
func (f *fakeSession) Attach(context.Context) error {
	f.calls = append(f.calls, "attach")
	return nil
}
func (f *fakeSession) Detach(context.Context) error {
	f.calls = append(f.calls, "detach")
	return f.detachErr
}
func (f *fakeSession) Unlock(context.Context) error {
	f.calls = append(f.calls, "unlock")
	return f.unlockErr
}

func TestParseLAN(t *testing.T) {
	pfx := netip.MustParsePrefix
	for _, c := range []struct {
		in    string
		auto  bool
		extra []netip.Prefix
	}{
		{in: "off"},
		{in: ""},
		{in: "auto", auto: true},
		{in: "192.168.1.36/24, 10.1.0.0/16", extra: []netip.Prefix{pfx("192.168.1.0/24"), pfx("10.1.0.0/16")}},
		// auto plus routed subnets the interfaces do not show.
		{in: "auto, 10.20.0.0/16", auto: true, extra: []netip.Prefix{pfx("10.20.0.0/16")}},
		{in: "100.64.0.0/10,auto", auto: true, extra: []netip.Prefix{pfx("100.64.0.0/10")}},
	} {
		l, err := parseLAN(c.in)
		if err != nil || l.auto != c.auto || !reflect.DeepEqual(l.extra, c.extra) {
			t.Fatalf("%q: %+v %v", c.in, l, err)
		}
	}
	for _, bad := range []string{"lan", "auto,off", "off,10.0.0.0/8"} {
		if _, err := parseLAN(bad); err == nil {
			t.Fatalf("%q accepted", bad)
		}
	}
	for _, pr := range interfacePrefixes("lo") {
		if pr.Addr().IsLoopback() {
			t.Fatalf("loopback listed: %v", pr)
		}
	}
}

func TestTeardownSession(t *testing.T) {
	ctxFn := func() (context.Context, context.CancelFunc) { return context.Background(), func() {} }
	newLog := func() (*slog.Logger, *bytes.Buffer) {
		var buf bytes.Buffer
		return slog.New(slog.NewTextHandler(&buf, nil)), &buf
	}

	t.Run("clean user stop unlocks and clears boot file", func(t *testing.T) {
		fs := &fakeSession{}
		log, _ := newLog()
		bootRemoved := false
		engClosed := false
		err := teardownSession(ctxFn, fs, func() error {
			engClosed = true
			return nil
		}, func() error {
			bootRemoved = true
			return nil
		}, false, true, log)
		if err != nil {
			t.Fatalf("teardownSession: %v", err)
		}
		if !engClosed || !bootRemoved {
			t.Fatalf("engClosed=%v bootRemoved=%v, want both true", engClosed, bootRemoved)
		}
		if !reflect.DeepEqual(fs.calls, []string{"detach", "unlock"}) {
			t.Fatalf("calls = %v, want [detach unlock]", fs.calls)
		}
	})

	t.Run("user stop with detach error still unlocks so host is not left offline", func(t *testing.T) {
		fs := &fakeSession{detachErr: errors.New("localized netsh element not found")}
		log, buf := newLog()
		bootRemoved := false
		err := teardownSession(ctxFn, fs, func() error { return nil }, func() error {
			bootRemoved = true
			return nil
		}, false, true, log)
		if err != nil {
			t.Fatalf("expected nil so SCM/systemd does not auto-restart VPN after user stop, got: %v", err)
		}
		if !reflect.DeepEqual(fs.calls, []string{"detach", "unlock"}) {
			t.Fatalf("calls = %v, want [detach unlock]", fs.calls)
		}
		if !bootRemoved {
			t.Fatal("boot kill switch file was not removed after unlock")
		}
		if !strings.Contains(buf.String(), "meshvpn down") {
			t.Fatalf("expected warning with recovery command, got:\n%s", buf.String())
		}
	})

	t.Run("user stop with unlock error stays fail-closed and preserves boot file", func(t *testing.T) {
		fs := &fakeSession{unlockErr: errors.New("wfp remove failed")}
		log, _ := newLog()
		bootRemoved := false
		err := teardownSession(ctxFn, fs, func() error { return nil }, func() error {
			bootRemoved = true
			return nil
		}, false, true, log)
		if err == nil || !strings.Contains(err.Error(), "meshvpn down") {
			t.Fatalf("expected fail-closed error mentioning meshvpn down, got: %v", err)
		}
		if bootRemoved {
			t.Fatal("boot kill switch file must not be removed when unlock failed")
		}
	})

	t.Run("system shutdown keeps kill switch and boot file", func(t *testing.T) {
		fs := &fakeSession{}
		log, buf := newLog()
		bootRemoved := false
		engClosed := false
		err := teardownSession(ctxFn, fs, func() error {
			engClosed = true
			return nil
		}, func() error {
			bootRemoved = true
			return nil
		}, true, true, log)
		if err != nil {
			t.Fatalf("teardownSession on shutdown: %v", err)
		}
		if !engClosed {
			t.Fatal("engine was not shut down")
		}
		if !reflect.DeepEqual(fs.calls, []string{"detach"}) {
			t.Fatalf("calls = %v, want [detach] (must not unlock on shutdown)", fs.calls)
		}
		if bootRemoved {
			t.Fatal("boot kill switch file must remain for next boot on shutdown")
		}
		if !strings.Contains(buf.String(), "meshvpn down") {
			t.Fatalf("expected recovery command note in shutdown log, got:\n%s", buf.String())
		}
	})
}

func TestShouldKeepKillSwitchOnStop(t *testing.T) {
	orig := systemStoppingCheck
	t.Cleanup(func() { systemStoppingCheck = orig })

	systemStoppingCheck = func(context.Context) bool { return false }
	if !shouldKeepKillSwitchOnStop(context.Background(), sigShutdown) {
		t.Fatal("sigShutdown must keep kill switch armed")
	}
	if shouldKeepKillSwitchOnStop(context.Background(), syscall.SIGTERM) {
		t.Fatal("normal SIGTERM must unlock")
	}
	systemStoppingCheck = func(context.Context) bool { return true }
	if !shouldKeepKillSwitchOnStop(context.Background(), syscall.SIGTERM) {
		t.Fatal("SIGTERM during system shutdown must keep kill switch armed")
	}
}

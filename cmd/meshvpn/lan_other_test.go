//go:build !windows && !android

package main

import (
	"context"
	"io"
	"log/slog"
	"net/netip"
	"strings"
	"testing"

	"meshvpn.local/client/platform/linux/session"
)

// recordRunner records the scripts fed to system commands.
type recordRunner struct{ stdin []string }

func (r *recordRunner) Run(_ context.Context, stdin, _ string, _ ...string) (string, error) {
	r.stdin = append(r.stdin, stdin)
	return "", nil
}

// `up --lan auto` started before DHCP: the kill switch has empty LAN sets
// at Lock, and the address that appears later must reach them without a
// gateway change or a restart, or SSH from the LAN stays cut.
func TestAutoLANAddressAppearsAfterUp(t *testing.T) {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	ctx := context.Background()
	p := netip.MustParsePrefix

	for _, c := range []struct {
		lan   string
		extra string // must be in the sets from the start
	}{
		{lan: "auto"},
		{lan: "auto,10.20.0.0/16", extra: "10.20.0.0/16"},
	} {
		spec, err := parseLAN(c.lan)
		if err != nil {
			t.Fatal(err)
		}
		s, err := parseSysFlags(t, "--geo-split=false").newSystem(nil, spec, true, log)
		if err != nil {
			t.Fatal(err)
		}
		if s.refreshLAN == nil {
			t.Fatalf("%s: no LAN refresh", c.lan)
		}
		r := &recordRunner{}
		var addrs []netip.Prefix
		sess := s.Session.(*session.Session)
		sess.Runner = r
		sess.InterfacePrefixes = func(string) ([]netip.Prefix, error) { return addrs, nil }

		if err := s.Lock(ctx); err != nil {
			t.Fatal(err)
		}
		lock := r.stdin[0]
		if !strings.Contains(lock, "set lan4 {") || !strings.Contains(lock, "chain input {") {
			t.Fatalf("%s: no LAN sets or input chain:\n%s", c.lan, lock)
		}
		if c.extra != "" && !strings.Contains(lock, c.extra) {
			t.Fatalf("%s: %s missing at Lock:\n%s", c.lan, c.extra, lock)
		}

		addrs = []netip.Prefix{p("192.168.10.5/24")}
		r.stdin = nil
		if err := s.refreshLAN(ctx); err != nil {
			t.Fatal(err)
		}
		if len(r.stdin) != 1 || !strings.Contains(r.stdin[0], "192.168.10.0/24") ||
			(c.extra != "" && !strings.Contains(r.stdin[0], c.extra)) {
			t.Fatalf("%s: update = %q", c.lan, r.stdin)
		}
		r.stdin = nil
		if err := s.refreshLAN(ctx); err != nil || len(r.stdin) != 0 {
			t.Fatalf("%s: unchanged addresses rewrote the sets: %q %v", c.lan, r.stdin, err)
		}
	}

	// An explicit list or "off" must never be overwritten by detection.
	for _, lan := range []string{"off", "10.1.0.0/16"} {
		spec, err := parseLAN(lan)
		if err != nil {
			t.Fatal(err)
		}
		s, err := parseSysFlags(t, "--geo-split=false").newSystem(nil, spec, true, log)
		if err != nil {
			t.Fatal(err)
		}
		if s.refreshLAN != nil || s.Session.(*session.Session).Config.AutoLAN {
			t.Fatalf("--lan %s: detection enabled", lan)
		}
	}
}

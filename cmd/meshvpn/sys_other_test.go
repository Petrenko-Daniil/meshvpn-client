//go:build !windows && !android

package main

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"io"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"meshvpn.local/client/engine/geosplit"
	"meshvpn.local/client/pathconf"
	"meshvpn.local/client/platform/linux/session"
	"meshvpn.local/client/platform/linux/sysexec"
)

func parseSysFlags(t *testing.T, args ...string) *sysFlags {
	t.Helper()
	fs := flag.NewFlagSet("up", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	sf := addSysFlags(fs)
	if err := fs.Parse(args); err != nil {
		t.Fatal(err)
	}
	return sf
}

// TestMonitorMarkFlag: --monitor-mark is off by default, reaches the
// session config when set, and must not collide with the other marks.
func TestMonitorMarkFlag(t *testing.T) {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	sysCfg := func(sf *sysFlags) session.Config {
		t.Helper()
		if err := sf.validate(); err != nil {
			t.Fatal(err)
		}
		s, err := sf.newSystem(nil, lanSpec{}, true, log)
		if err != nil {
			t.Fatal(err)
		}
		return s.Session.(*session.Session).Config
	}
	if c := sysCfg(parseSysFlags(t, "--geo-split=false")); c.MonitorMark != 0 || c.KillSwitch().MonitorMark != 0 || c.Routes().MonitorMark != 0 {
		t.Fatalf("monitor mark on by default: %#x", c.MonitorMark)
	}
	if c := sysCfg(parseSysFlags(t, "--geo-split=false", "--monitor-mark", "0x4d58")); c.KillSwitch().MonitorMark != 0x4d58 || c.Routes().MonitorMark != 0x4d58 {
		t.Fatalf("monitor mark not wired: %+v", c)
	}
	for _, args := range [][]string{
		{"--monitor-mark", "0x4d56"},                     // = --mark
		{"--monitor-mark", "0x4d57"},                     // = --geo-mark (geo-split on by default)
		{"--monitor-mark", "0x100000000"},                // > 32 bit
		{"--mark", "0x10", "--monitor-mark", "0x10"},     // = custom --mark
		{"--geo-mark", "0x20", "--monitor-mark", "0x20"}, // = custom --geo-mark
	} {
		if err := parseSysFlags(t, args...).validate(); err == nil {
			t.Errorf("%v accepted", args)
		}
	}
	// With geo-split off its mark is free.
	if err := parseSysFlags(t, "--geo-split=false", "--monitor-mark", "0x4d57").validate(); err != nil {
		t.Errorf("geo mark rejected with geo-split off: %v", err)
	}
}

func TestGeoSessionWiring(t *testing.T) {
	if defaultDirectMark != session.DefaultDirectMark {
		t.Fatalf("defaultDirectMark=%#x, want session.DefaultDirectMark=%#x", defaultDirectMark, session.DefaultDirectMark)
	}
	t.Setenv("RUNTIME_DIRECTORY", t.TempDir())
	over := t.TempDir()
	if err := os.WriteFile(filepath.Join(over, geosplit.CIDRFile), []byte("198.51.100.0/24\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	sf := parseSysFlags(t, "--geo-dir", over, "--geo-dns", "198.51.100.53")
	if err := sf.validate(); err != nil {
		t.Fatal(err)
	}
	s, err := sf.newSystem(nil, lanSpec{}, true, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	sc := s.Session.(*session.Session).Config
	if sc.DirectMark != session.DefaultDirectMark || sc.DirectDNS.String() != "198.51.100.53" {
		t.Fatalf("session geo config: %+v", sc)
	}
}

func TestWriteAndRemoveBootKillSwitch(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "killswitch.nft")
	if err := writeBootKillSwitch(path, "table inet meshvpn_client {}\n"); err != nil {
		t.Fatalf("writeBootKillSwitch: %v", err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("mode = %o, want 0600", info.Mode().Perm())
	}
	if err := removeBootKillSwitch(path); err != nil {
		t.Fatalf("removeBootKillSwitch: %v", err)
	}
	if err := removeBootKillSwitch(path); err != nil {
		t.Fatalf("second removeBootKillSwitch should be idempotent: %v", err)
	}
}

func TestWrapPreLockError(t *testing.T) {
	baseErr := errors.New("broken config")

	t.Run("no boot kill switch leaves error untouched", func(t *testing.T) {
		dir := t.TempDir()
		var buf bytes.Buffer
		log := slog.New(slog.NewTextHandler(&buf, nil))
		got := wrapPreLockError(dir, baseErr, log)
		if !errors.Is(got, baseErr) || got.Error() != baseErr.Error() {
			t.Fatalf("got %v, want unwrapped baseErr", got)
		}
		if buf.Len() != 0 {
			t.Fatalf("unexpected log: %s", buf.String())
		}
	})

	t.Run("empty boot kill switch leaves error untouched", func(t *testing.T) {
		dir := t.TempDir()
		if err := writeBootKillSwitch(bootKillSwitchPath(dir), ""); err != nil {
			t.Fatal(err)
		}
		got := wrapPreLockError(dir, baseErr, slog.New(slog.NewTextHandler(io.Discard, nil)))
		if !errors.Is(got, baseErr) || got.Error() != baseErr.Error() {
			t.Fatalf("got %v, want unwrapped baseErr", got)
		}
	})

	t.Run("armed boot kill switch stays on disk and error explains recovery", func(t *testing.T) {
		dir := t.TempDir()
		ksPath := bootKillSwitchPath(dir)
		if err := writeBootKillSwitch(ksPath, "table inet meshvpn_client {}\n"); err != nil {
			t.Fatal(err)
		}
		var buf bytes.Buffer
		log := slog.New(slog.NewTextHandler(&buf, nil))
		got := wrapPreLockError(dir, baseErr, log)
		if !errors.Is(got, baseErr) {
			t.Fatalf("wrapped error lost baseErr: %v", got)
		}
		wantRecover := "sudo meshvpn down --state-dir " + dir
		wantFallback := "sudo nft delete table inet meshvpn_client && sudo rm -f " + ksPath
		for _, want := range []string{ksPath, wantRecover, wantFallback} {
			if !strings.Contains(got.Error(), want) {
				t.Fatalf("error missing %q: %v", want, got)
			}
			if !strings.Contains(buf.String(), want) {
				t.Fatalf("log missing %q: %s", want, buf.String())
			}
		}
		if !strings.Contains(buf.String(), "level=ERROR") {
			t.Fatalf("expected ERROR log level, got: %s", buf.String())
		}
		if _, err := os.Stat(ksPath); err != nil {
			t.Fatalf("boot kill switch file must remain armed on disk: %v", err)
		}
	})

	t.Run("cmdUp broken paths keeps boot kill switch and records recovery in status", func(t *testing.T) {
		dir := t.TempDir()
		ksPath := bootKillSwitchPath(dir)
		if err := writeBootKillSwitch(ksPath, "table inet meshvpn_client {}\n"); err != nil {
			t.Fatal(err)
		}
		badPaths := filepath.Join(dir, "paths.json")
		if err := os.WriteFile(badPaths, []byte("{not-json"), 0o600); err != nil {
			t.Fatal(err)
		}
		var stderr bytes.Buffer
		err := cmdUp([]string{"--paths", badPaths, "--state-dir", dir}, &stderr)
		if err == nil {
			t.Fatal("expected cmdUp to fail on broken paths.json")
		}
		wantRecover := "sudo meshvpn down --state-dir " + dir
		if !strings.Contains(err.Error(), wantRecover) {
			t.Fatalf("cmdUp error missing %q: %v", wantRecover, err)
		}
		if !strings.Contains(stderr.String(), wantRecover) {
			t.Fatalf("cmdUp stderr missing %q: %s", wantRecover, stderr.String())
		}
		statusBytes, rerr := os.ReadFile(statusFilePath(dir))
		if rerr != nil {
			t.Fatalf("read status file: %v", rerr)
		}
		if !strings.Contains(string(statusBytes), wantRecover) {
			t.Fatalf("status.json missing %q: %s", wantRecover, statusBytes)
		}
		if _, serr := os.Stat(ksPath); serr != nil {
			t.Fatalf("boot kill switch file must not be removed on pre-lock failure: %v", serr)
		}
	})
}

// The bundle updater must go through the session, which re-applies the table
// from its own endpoint list.
func TestAllowEndpointsUpdatesSession(t *testing.T) {
	s, err := parseSysFlags(t, "--geo-split=false").newSystem(nil, lanSpec{}, true, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	sess := s.Session.(*session.Session)
	sess.Runner = &sysexec.Fake{}
	ep := pathconf.Endpoint{Addr: netip.MustParseAddr("203.0.113.5"), Port: 443, Proto: "tcp"}
	if err := s.allowEndpoints(context.Background(), []pathconf.Endpoint{ep}); err != nil {
		t.Fatal(err)
	}
	if got := sess.Config.Endpoints; len(got) != 1 || got[0].Addr != ep.Addr {
		t.Fatalf("session endpoints: %v", got)
	}
}

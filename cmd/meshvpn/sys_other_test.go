//go:build !windows && !android

package main

import (
	"flag"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"testing"

	"meshvpn.local/client/engine/geosplit"
	"meshvpn.local/client/platform/linux/session"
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
		s, err := sf.newSystem(nil, nil, true, log)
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
	s, err := sf.newSystem(nil, nil, true, slog.New(slog.NewTextHandler(io.Discard, nil)))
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

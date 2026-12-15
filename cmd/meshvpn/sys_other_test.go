//go:build !windows

package main

import (
	"flag"
	"io"
	"log/slog"
	"testing"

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

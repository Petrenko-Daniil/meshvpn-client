//go:build windows

package main

import (
	"flag"
	"io"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"testing"

	winsession "meshvpn.local/client/platform/windows/session"
)

// TestMonitorAppFlag: --monitor-app is off by default and accepts only an
// existing executable named by an absolute path.
func TestMonitorAppFlag(t *testing.T) {
	parse := func(args ...string) *sysFlags {
		fs := flag.NewFlagSet("up", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		sf := addSysFlags(fs)
		if err := fs.Parse(args); err != nil {
			t.Fatal(err)
		}
		return sf
	}
	if err := parse().validate(); err != nil || *parse().monitorApp != "" {
		t.Fatalf("default: %v", err)
	}
	exe := filepath.Join(t.TempDir(), "meshmon.exe")
	if err := os.WriteFile(exe, []byte("MZ"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := parse("--monitor-app", exe).validate(); err != nil {
		t.Fatalf("valid path rejected: %v", err)
	}
	for _, bad := range []string{"meshmon.exe", filepath.Join(t.TempDir(), "missing.exe"), t.TempDir()} {
		if err := parse("--monitor-app", bad).validate(); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestNewSystemAutoLANWiring(t *testing.T) {
	fs := flag.NewFlagSet("up", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	sf := addSysFlags(fs)
	if err := fs.Parse(nil); err != nil {
		t.Fatal(err)
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	extra := []netip.Prefix{netip.MustParsePrefix("10.20.0.0/16")}

	autoSys, err := sf.newSystem(nil, lanSpec{auto: true, extra: extra}, true, log)
	if err != nil {
		t.Fatalf("newSystem(auto): %v", err)
	}
	ws := autoSys.Session.(*winsession.Session)
	if !ws.Config.AutoLAN || autoSys.refreshLAN == nil {
		t.Fatalf("expected AutoLAN and refreshLAN wired: auto=%v refresh=%v", ws.Config.AutoLAN, autoSys.refreshLAN != nil)
	}
	if !slices.Equal(ws.Config.ExtraLAN, extra) || len(ws.Config.LAN) != 0 {
		t.Fatalf("unexpected LAN config: lan=%v extra=%v", ws.Config.LAN, ws.Config.ExtraLAN)
	}

	fixedSys, err := sf.newSystem(nil, lanSpec{auto: false, extra: extra}, true, log)
	if err != nil {
		t.Fatalf("newSystem(fixed): %v", err)
	}
	wsFixed := fixedSys.Session.(*winsession.Session)
	if wsFixed.Config.AutoLAN || fixedSys.refreshLAN != nil {
		t.Fatalf("fixed LAN should not enable AutoLAN or refreshLAN")
	}
	if !slices.Equal(wsFixed.Config.LAN, extra) {
		t.Fatalf("fixed LAN = %v, want %v", wsFixed.Config.LAN, extra)
	}
}

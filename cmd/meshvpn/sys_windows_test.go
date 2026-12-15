//go:build windows

package main

import (
	"flag"
	"io"
	"os"
	"path/filepath"
	"testing"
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

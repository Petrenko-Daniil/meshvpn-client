//go:build windows

package main

import (
	"testing"
)

func TestStateDirFromArgs(t *testing.T) {
	const def = `C:\ProgramData\MeshVPN`
	cases := []struct {
		name string
		args []string
		want string
	}{
		{"empty", nil, def},
		{"default", []string{"up", "--lan", "auto"}, def},
		{"long space", []string{"up", "--state-dir", `C:\custom\meshvpn`}, `C:\custom\meshvpn`},
		{"long eq", []string{"up", `--state-dir=C:\custom\meshvpn`}, `C:\custom\meshvpn`},
		{"short space", []string{"up", "-state-dir", `D:\state`}, `D:\state`},
		{"short eq", []string{"up", `-state-dir=D:\state`}, `D:\state`},
		{"after terminator", []string{"up", "--", "--state-dir", `D:\ignored`}, def},
		{"missing value", []string{"up", "--state-dir"}, def},
		{"empty value", []string{"up", "--state-dir="}, def},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := stateDirFromArgs(tc.args, def); got != tc.want {
				t.Fatalf("stateDirFromArgs(%q) = %q, want %q", tc.args, got, tc.want)
			}
		})
	}
}

func TestSameWindowsPath(t *testing.T) {
	if !sameWindowsPath(`C:\ProgramData\MeshVPN`, `c:\programdata\meshvpn\`) {
		t.Fatal("expected case-insensitive cleaned paths to match")
	}
	if sameWindowsPath(`C:\ProgramData\MeshVPN`, `C:\Other\MeshVPN`) {
		t.Fatal("expected distinct paths not to match")
	}
}

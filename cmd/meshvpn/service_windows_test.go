//go:build windows

package main

import (
	"errors"
	"slices"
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

func TestAbsRulesArg(t *testing.T) {
	fakeAbs := func(p string) (string, error) {
		if p == "bad.json" {
			return "", errors.New("abs failed")
		}
		if len(p) >= 3 && p[1] == ':' && p[2] == '\\' {
			return p, nil
		}
		return `C:\work\` + p, nil
	}

	cases := []struct {
		name string
		args []string
		want []string
	}{
		{"empty", nil, nil},
		{"no rules flag", []string{"--lan", "auto"}, []string{"--lan", "auto"}},
		{"long space", []string{"--rules", "rules.json"}, []string{"--rules", `C:\work\rules.json`}},
		{"long eq", []string{"--rules=rules.json"}, []string{`--rules=C:\work\rules.json`}},
		{"short space", []string{"-rules", `sub\rules.json`}, []string{"-rules", `C:\work\sub\rules.json`}},
		{"short eq", []string{`-rules=.\rules.json`}, []string{`-rules=C:\work\.\rules.json`}},
		{"already abs", []string{"--rules", `C:\ProgramData\MeshVPN\rules.json`}, []string{"--rules", `C:\ProgramData\MeshVPN\rules.json`}},
		{"multiple", []string{"--rules", "a.json", "--rules=b.json"}, []string{"--rules", `C:\work\a.json`, `--rules=C:\work\b.json`}},
		{"after terminator", []string{"--", "--rules", "rules.json"}, []string{"--", "--rules", "rules.json"}},
		{"missing value", []string{"--rules"}, []string{"--rules"}},
		{"empty space value", []string{"--rules", ""}, []string{"--rules", ""}},
		{"empty eq value", []string{"--rules="}, []string{"--rules="}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			orig := slices.Clone(tc.args)
			got, err := absRulesArg(tc.args, fakeAbs)
			if err != nil {
				t.Fatalf("absRulesArg(%q): %v", tc.args, err)
			}
			if !slices.Equal(got, tc.want) {
				t.Fatalf("absRulesArg(%q) = %q, want %q", tc.args, got, tc.want)
			}
			if !slices.Equal(tc.args, orig) {
				t.Fatalf("input mutated: got %q, want %q", tc.args, orig)
			}
		})
	}

	if _, err := absRulesArg([]string{"--rules", "bad.json"}, fakeAbs); err == nil {
		t.Fatal("expected error from abs callback")
	}
}

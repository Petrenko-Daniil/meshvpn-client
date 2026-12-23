//go:build windows

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"
	"time"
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

func TestCleanupAfterUninstall(t *testing.T) {
	t.Run("refuses while up.lock is held", func(t *testing.T) {
		dir := t.TempDir()
		lk, err := acquireUpLock(dir)
		if err != nil {
			t.Fatal(err)
		}
		defer lk.release()

		called := false
		err = cleanupAfterUninstall(dir, func(context.Context) error {
			called = true
			return nil
		})
		if err == nil {
			t.Fatal("expected refusal while up.lock is held")
		}
		if called {
			t.Fatal("downFn must not be called while up.lock is held")
		}
		for _, want := range []string{"service removed", "still running", "meshvpn down"} {
			if !strings.Contains(err.Error(), want) {
				t.Fatalf("error %q missing %q", err.Error(), want)
			}
		}
		if strings.Contains(err.Error(), "pid ") {
			t.Fatalf("unexpected pid without status.json: %q", err.Error())
		}
	})

	t.Run("includes live pid from status.json", func(t *testing.T) {
		dir := t.TempDir()
		lk, err := acquireUpLock(dir)
		if err != nil {
			t.Fatal(err)
		}
		defer lk.release()

		b, err := json.Marshal(statusReport{
			State:     statusConnected,
			PID:       os.Getpid(),
			Running:   true,
			StartedAt: time.Now().UTC(),
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(statusFilePath(dir), b, 0o600); err != nil {
			t.Fatal(err)
		}

		err = cleanupAfterUninstall(dir, func(context.Context) error {
			t.Fatal("downFn must not be called while up.lock is held")
			return nil
		})
		wantPID := fmt.Sprintf("pid %d", os.Getpid())
		if err == nil || !strings.Contains(err.Error(), wantPID) {
			t.Fatalf("err = %v, want %q", err, wantPID)
		}
	})

	t.Run("fails closed when lock cannot be opened", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.Mkdir(upLockPath(dir), 0o700); err != nil {
			t.Fatal(err)
		}
		called := false
		err := cleanupAfterUninstall(dir, func(context.Context) error {
			called = true
			return nil
		})
		if err == nil || called {
			t.Fatalf("called=%v err=%v, want refusal without calling downFn", called, err)
		}
		if !strings.Contains(err.Error(), "service removed") {
			t.Fatalf("error %q missing %q", err.Error(), "service removed")
		}
	})

	t.Run("holds lock during cleanup and releases after", func(t *testing.T) {
		dir := t.TempDir()
		called := false
		err := cleanupAfterUninstall(dir, func(context.Context) error {
			called = true
			if _, lockErr := acquireUpLock(dir); !errors.Is(lockErr, errUpRunning) {
				if lockErr == nil {
					return errors.New("expected up.lock held during cleanup, got nil")
				}
				return fmt.Errorf("expected up.lock held during cleanup, got %w", lockErr)
			}
			return nil
		})
		if err != nil {
			t.Fatalf("cleanupAfterUninstall failed: %v", err)
		}
		if !called {
			t.Fatal("downFn was not called")
		}
		lk, err := acquireUpLock(dir)
		if err != nil {
			t.Fatalf("expected up.lock free after cleanup, got %v", err)
		}
		lk.release()
	})
}

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// hasBootKillSwitchFile reports whether this platform persists a killswitch.nft
// file that runDown cleans up (see sys_other.go vs sys_windows.go/sys_android.go).
func hasBootKillSwitchFile() bool {
	return runtime.GOOS != "windows" && runtime.GOOS != "android"
}

func TestUpLockExclusion(t *testing.T) {
	dir := t.TempDir()
	lk, err := acquireUpLock(dir)
	if err != nil {
		t.Fatalf("first acquireUpLock: %v", err)
	}
	if _, err := acquireUpLock(dir); !errors.Is(err, errUpRunning) {
		lk.release()
		t.Fatalf("second acquireUpLock err = %v, want errUpRunning", err)
	}
	lk.release()

	lk2, err := acquireUpLock(dir)
	if err != nil {
		t.Fatalf("acquireUpLock after release: %v", err)
	}
	lk2.release()
}

func TestDownRefusesWhileUpRunning(t *testing.T) {
	writeBoot := func(t *testing.T, dir string) string {
		t.Helper()
		p := filepath.Join(dir, "killswitch.nft")
		if err := os.WriteFile(p, []byte("table inet meshvpn_client {}\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}

	t.Run("without status file", func(t *testing.T) {
		dir := t.TempDir()
		ks := writeBoot(t, dir)
		lk, err := acquireUpLock(dir)
		if err != nil {
			t.Fatal(err)
		}
		defer lk.release()

		called := false
		var stderr bytes.Buffer
		err = runDown([]string{"--state-dir", dir}, &stderr, func(context.Context, *sysFlags) error {
			called = true
			return nil
		})
		if err == nil {
			t.Fatal("expected runDown to refuse while up.lock is held")
		}
		if called {
			t.Fatal("downFn must not be called while up.lock is held")
		}
		for _, want := range []string{"still running", "--force"} {
			if !strings.Contains(err.Error(), want) {
				t.Fatalf("error %q missing %q", err.Error(), want)
			}
		}
		if strings.Contains(err.Error(), "pid ") {
			t.Fatalf("unexpected pid in error without status.json: %q", err.Error())
		}
		if _, statErr := os.Stat(ks); statErr != nil {
			t.Fatalf("killswitch.nft must remain when down is refused: %v", statErr)
		}
	})

	t.Run("includes live pid from status.json", func(t *testing.T) {
		dir := t.TempDir()
		lk, err := acquireUpLock(dir)
		if err != nil {
			t.Fatal(err)
		}
		defer lk.release()

		rep := statusReport{
			State:     statusConnected,
			PID:       os.Getpid(),
			Running:   true,
			StartedAt: time.Now().UTC(),
		}
		b, err := json.Marshal(rep)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(statusFilePath(dir), b, 0o600); err != nil {
			t.Fatal(err)
		}

		var stderr bytes.Buffer
		err = runDown([]string{"--state-dir", dir}, &stderr, func(context.Context, *sysFlags) error {
			t.Fatal("downFn must not be called while up.lock is held")
			return nil
		})
		if err == nil {
			t.Fatal("expected runDown to refuse")
		}
		wantPID := fmt.Sprintf("pid %d", os.Getpid())
		if !strings.Contains(err.Error(), wantPID) {
			t.Fatalf("error %q missing %q", err.Error(), wantPID)
		}
	})

	t.Run("omits stale zero pid from status.json", func(t *testing.T) {
		dir := t.TempDir()
		lk, err := acquireUpLock(dir)
		if err != nil {
			t.Fatal(err)
		}
		defer lk.release()

		rep := statusReport{State: statusConnected, PID: 0, Running: true}
		b, err := json.Marshal(rep)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(statusFilePath(dir), b, 0o600); err != nil {
			t.Fatal(err)
		}

		var stderr bytes.Buffer
		err = runDown([]string{"--state-dir", dir}, &stderr, func(context.Context, *sysFlags) error {
			t.Fatal("downFn must not be called")
			return nil
		})
		if err == nil {
			t.Fatal("expected runDown to refuse")
		}
		if strings.Contains(err.Error(), "pid ") {
			t.Fatalf("unexpected pid in error for dead/zero pid: %q", err.Error())
		}
	})
}

func TestDownForceBypassesLiveLock(t *testing.T) {
	dir := t.TempDir()
	ks := filepath.Join(dir, "killswitch.nft")
	if err := os.WriteFile(ks, []byte("table inet meshvpn_client {}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	lk, err := acquireUpLock(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer lk.release()

	called := false
	var stderr bytes.Buffer
	err = runDown([]string{"--state-dir", dir, "--force"}, &stderr, func(context.Context, *sysFlags) error {
		called = true
		return nil
	})
	if err != nil {
		t.Fatalf("runDown --force failed: %v", err)
	}
	if !called {
		t.Fatal("downFn was not called with --force")
	}
	if !strings.Contains(stderr.String(), "warning") || !strings.Contains(stderr.String(), "forcing teardown") {
		t.Fatalf("expected force warning on stderr, got: %q", stderr.String())
	}
	if hasBootKillSwitchFile() {
		if _, statErr := os.Stat(ks); !os.IsNotExist(statErr) {
			t.Fatalf("expected killswitch.nft removed by --force, err=%v", statErr)
		}
	}
}

// expectUpLocked is what a first `up` would meet if it started now.
func expectUpLocked(dir string) error {
	lk, err := acquireUpLock(dir)
	if errors.Is(err, errUpRunning) {
		return nil
	}
	if err != nil {
		return err
	}
	lk.release()
	return errors.New("a first up could lock the state dir during down")
}

// A first `up` that starts while `down` runs must not get the lock, even when
// there was no lock file or state directory before.
func TestDownLocksOutConcurrentFirstUp(t *testing.T) {
	for name, sub := range map[string]string{
		"missing up.lock":   "",
		"missing state dir": filepath.Join("absent", "state"),
	} {
		t.Run(name, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), sub)
			called := false
			var stderr bytes.Buffer
			err := runDown([]string{"--state-dir", dir}, &stderr, func(context.Context, *sysFlags) error {
				called = true
				return expectUpLocked(dir)
			})
			if err != nil {
				t.Fatalf("runDown failed: %v", err)
			}
			if !called {
				t.Fatal("downFn was not called")
			}
			if runtime.GOOS != "windows" {
				for p, want := range map[string]os.FileMode{dir: 0o700, upLockPath(dir): 0o600} {
					if sub == "" && p == dir {
						continue // made by the test, not by down
					}
					st, err := os.Stat(p)
					if err != nil {
						t.Fatal(err)
					}
					if got := st.Mode().Perm(); got != want {
						t.Errorf("%s mode %v, want %v", p, got, want)
					}
				}
			}
			lk, err := acquireUpLock(dir)
			if err != nil {
				t.Fatalf("expected up.lock free after runDown, got %v", err)
			}
			lk.release()
		})
	}
}

func TestDownWithoutUsableLock(t *testing.T) {
	// A directory in place of the lock file cannot be opened for locking.
	setup := func(t *testing.T) (dir, ks string) {
		t.Helper()
		dir = t.TempDir()
		if err := os.Mkdir(upLockPath(dir), 0o700); err != nil {
			t.Fatal(err)
		}
		ks = filepath.Join(dir, "killswitch.nft")
		if err := os.WriteFile(ks, []byte("table inet meshvpn_client {}\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		return dir, ks
	}

	t.Run("fails closed", func(t *testing.T) {
		dir, ks := setup(t)
		var stderr bytes.Buffer
		err := runDown([]string{"--state-dir", dir}, &stderr, func(context.Context, *sysFlags) error {
			t.Fatal("downFn must not be called without the lock")
			return nil
		})
		if err == nil || !strings.Contains(err.Error(), "--force") {
			t.Fatalf("err = %v, want a refusal naming --force", err)
		}
		if _, statErr := os.Stat(ks); statErr != nil {
			t.Fatalf("killswitch.nft must remain: %v", statErr)
		}
	})

	t.Run("force proceeds", func(t *testing.T) {
		dir, _ := setup(t)
		called := false
		var stderr bytes.Buffer
		err := runDown([]string{"--state-dir", dir, "--force"}, &stderr, func(context.Context, *sysFlags) error {
			called = true
			return nil
		})
		if err != nil || !called {
			t.Fatalf("called=%v err=%v", called, err)
		}
		if !strings.Contains(stderr.String(), "ignoring up lock check error") {
			t.Fatalf("expected warning, got %q", stderr.String())
		}
	})
}

func TestDownCleansUpLeftovers(t *testing.T) {
	t.Run("released up.lock cleans up and holds lock during teardown", func(t *testing.T) {
		dir := t.TempDir()
		ks := filepath.Join(dir, "killswitch.nft")
		if err := os.WriteFile(ks, []byte("table inet meshvpn_client {}\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		// Simulate a dead process: up.lock exists on disk, lock released.
		lk, err := acquireUpLock(dir)
		if err != nil {
			t.Fatal(err)
		}
		lk.release()

		called := false
		var stderr bytes.Buffer
		err = runDown([]string{"--state-dir", dir}, &stderr, func(context.Context, *sysFlags) error {
			called = true
			if _, lockErr := acquireUpLock(dir); !errors.Is(lockErr, errUpRunning) {
				if lockErr == nil {
					return errors.New("expected up.lock held during downFn, got nil")
				}
				return fmt.Errorf("expected up.lock held during downFn, got %w", lockErr)
			}
			return nil
		})
		if err != nil {
			t.Fatalf("runDown failed: %v", err)
		}
		if !called {
			t.Fatal("downFn was not called")
		}
		if hasBootKillSwitchFile() {
			if _, statErr := os.Stat(ks); !os.IsNotExist(statErr) {
				t.Fatalf("expected killswitch.nft removed, err=%v", statErr)
			}
		}
		// Lock must be released once down returns.
		lk2, err := acquireUpLock(dir)
		if err != nil {
			t.Fatalf("expected up.lock free after runDown, got %v", err)
		}
		lk2.release()
	})
}

func TestUpRunningForUpError(t *testing.T) {
	dir := t.TempDir()
	err := upRunningForUpError(dir)
	if !strings.Contains(err.Error(), "already running") {
		t.Fatalf("unexpected error: %v", err)
	}
}

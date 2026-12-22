package enroll

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

const (
	dirPerm  os.FileMode = 0o700
	filePerm os.FileMode = 0o600
)

// DefaultStateDir returns the default client state directory:
//  1. $STATE_DIRECTORY when set (systemd StateDirectory=meshvpn)
//  2. %ProgramData%\MeshVPN on Windows
//  3. /var/lib/meshvpn when running as root (euid == 0)
//  4. $XDG_STATE_HOME/meshvpn (or $HOME/.local/state/meshvpn)
func DefaultStateDir() string {
	return defaultStateDir(runtime.GOOS, os.Getenv, os.Geteuid, os.UserHomeDir)
}

func defaultStateDir(goos string, getenv func(string) string, geteuid func() int, userHome func() (string, error)) string {
	if sd := getenv("STATE_DIRECTORY"); sd != "" {
		// systemd may join multiple StateDirectory paths with ':'.
		first, _, _ := strings.Cut(sd, ":")
		if first != "" {
			return first
		}
	}
	if goos == "windows" {
		pd := getenv("ProgramData")
		if pd == "" {
			pd = `C:\ProgramData`
		}
		return filepath.Join(pd, "MeshVPN")
	}
	if geteuid() == 0 {
		return "/var/lib/meshvpn"
	}
	if xdg := getenv("XDG_STATE_HOME"); xdg != "" {
		return filepath.Join(xdg, "meshvpn")
	}
	if home, err := userHome(); err == nil && home != "" {
		return filepath.Join(home, ".local", "state", "meshvpn")
	}
	return filepath.Join(os.TempDir(), "meshvpn-state")
}

// writeFileAtomic writes data to path atomically via a same-directory temporary
// file created with perm (never briefly exposing secrets with wider mode bits).
// On Windows, a newly created parent directory receives a protected restrictive
// DACL, pre-existing parent directories are left untouched, and each temporary
// file is created with a protected restrictive DACL that is preserved on rename.
func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	if err := ensureStateDir(dir); err != nil {
		return fmt.Errorf("create state dir: %w", err)
	}
	var rnd [8]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return fmt.Errorf("temp file suffix: %w", err)
	}
	tmpPath := filepath.Join(dir, "."+filepath.Base(path)+".tmp-"+hex.EncodeToString(rnd[:]))
	f, err := createPrivateFile(tmpPath, perm)
	if err != nil {
		return fmt.Errorf("create temp file: %w", err)
	}
	cleanup := func() {
		_ = f.Close()
		_ = os.Remove(tmpPath)
	}
	if _, err := f.Write(data); err != nil {
		cleanup()
		return fmt.Errorf("write temp file: %w", err)
	}
	if err := f.Sync(); err != nil {
		cleanup()
		return fmt.Errorf("sync temp file: %w", err)
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("close temp file: %w", err)
	}
	if err := os.Rename(tmpPath, path); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("replace %s: %w", filepath.Base(path), err)
	}
	return nil
}

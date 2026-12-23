//go:build windows

package main

import (
	"errors"
	"os"
	"path/filepath"

	"golang.org/x/sys/windows"

	"meshvpn.local/client/platform/windows/service"
)

func openUpLockFile(path string, create bool) (*os.File, error) {
	if create {
		if err := service.EnsurePrivateDir(filepath.Dir(path)); err != nil {
			return nil, err
		}
		return service.OpenPrivateFile(path)
	}
	// LockFileEx with LOCKFILE_EXCLUSIVE_LOCK requires write access on Windows.
	return os.OpenFile(path, os.O_RDWR, 0) //nolint:gosec // fixed name in state dir
}

func tryLockUpFile(f *os.File) (bool, error) {
	var ol windows.Overlapped
	err := windows.LockFileEx(
		windows.Handle(f.Fd()),
		windows.LOCKFILE_EXCLUSIVE_LOCK|windows.LOCKFILE_FAIL_IMMEDIATELY,
		0, 1, 0, &ol,
	)
	if err == nil {
		return true, nil
	}
	if errors.Is(err, windows.ERROR_LOCK_VIOLATION) {
		return false, nil
	}
	return false, err
}

func unlockUpFile(f *os.File) error {
	var ol windows.Overlapped
	return windows.UnlockFileEx(windows.Handle(f.Fd()), 0, 1, 0, &ol)
}

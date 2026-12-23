//go:build !windows

package main

import (
	"errors"
	"os"
	"syscall"
)

func processAlive(pid int) bool {
	if pid <= 0 {
		return false
	}
	err := syscall.Kill(pid, 0)
	return err == nil || errors.Is(err, syscall.EPERM)
}

func readStatusFile(path string) ([]byte, error) {
	return os.ReadFile(path) //nolint:gosec // fixed name in state dir
}

func isStatusRetryable(error) bool { return false }

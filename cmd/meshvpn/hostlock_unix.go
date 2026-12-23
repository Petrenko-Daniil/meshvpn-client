//go:build !windows

package main

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

// hostStateDir is fixed: it must not follow --state-dir or the environment.
// It is root-only, so an unprivileged user can neither hold the lock nor forge
// its record, and unlike /run/meshvpn systemd never removes it.
const hostStateDir = "/var/lib/meshvpn"

// defaultHostLockPath names the lock after the network namespace, which is the
// scope of the nft table.
func defaultHostLockPath() (string, error) {
	ns, err := os.Readlink("/proc/self/ns/net")
	if errors.Is(err, fs.ErrNotExist) {
		return filepath.Join(hostStateDir, "killswitch.lock"), nil
	}
	if err != nil {
		return "", err
	}
	ns = strings.Trim(strings.TrimPrefix(ns, "net:"), "[]")
	return filepath.Join(hostStateDir, "killswitch-"+ns+".lock"), nil
}

// hostLockUnavailable reports the one case that goes on without the host lock:
// root of a user namespace (rootless tests and containers) cannot write the
// host's state directory, and its kill switch is not the host's.
func hostLockUnavailable(err error) bool {
	if !errors.Is(err, fs.ErrPermission) && !errors.Is(err, unix.EROFS) {
		return false
	}
	m, rerr := os.ReadFile("/proc/self/uid_map")
	return rerr == nil && os.Geteuid() == 0 && strings.Join(strings.Fields(string(m)), " ") != "0 0 4294967295"
}

// stopUpProcess asks the `up` holding the lock at path to stop cleanly
// (SIGTERM). Only a process that has the lock file open is signalled, so a
// stale record cannot hit an unrelated one.
func stopUpProcess(path string, pid int) error {
	// The handle pins the process (pidfd) before it is inspected.
	p, err := os.FindProcess(pid)
	if err != nil {
		return errStaleHolder
	}
	defer func() { _ = p.Release() }()
	if !hasFileOpen(pid, path) {
		return errStaleHolder
	}
	if err := p.Signal(syscall.SIGTERM); err != nil && !errors.Is(err, os.ErrProcessDone) {
		return fmt.Errorf("cannot stop meshvpn up (pid %d): %w (nothing was changed; stop it, then run `meshvpn down` again)", pid, err)
	}
	return nil
}

func hasFileOpen(pid int, path string) bool {
	want, err := os.Stat(path)
	if err != nil {
		return false
	}
	dir := fmt.Sprintf("/proc/%d/fd", pid)
	fds, err := os.ReadDir(dir)
	if err != nil {
		return false
	}
	for _, fd := range fds {
		if st, err := os.Stat(filepath.Join(dir, fd.Name())); err == nil && os.SameFile(st, want) {
			return true
		}
	}
	return false
}

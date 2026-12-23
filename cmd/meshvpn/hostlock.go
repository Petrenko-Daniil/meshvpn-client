package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"time"
)

// The kill switch is one per host, but up.lock is one per state directory.
// `up` and `down` therefore also share a host lock at a fixed place, which
// records who holds it: "<role> <pid>". `down` can then see (and with --force
// stop) an `up` started with any state directory.

const (
	hostRoleUp   = "up"
	hostRoleDown = "down"

	// hostLockWait covers a stopping `up`: Detach and Unlock, each bounded
	// by sysTimeout, normally take far less.
	hostLockWait = 45 * time.Second
	hostLockPoll = 50 * time.Millisecond

	// The record starts past byte 0, which Windows locks exclusively.
	hostRecordOffset = 1
)

// errStaleHolder: the recorded process does not hold the lock (the new holder
// has not written its record yet).
var errStaleHolder = errors.New("stale host lock record")

// Replaced in tests.
var (
	hostLockPath = defaultHostLockPath
	stopUp       = stopUpProcess
)

// takeHostLock takes the host lock as role. It waits for a `down` to finish.
// For a running `up` it returns errUpRunning if stop is nil; otherwise it calls
// stop once and waits for that process to release the lock. It never returns a
// lock while another process holds it. The result is safe to release even when
// err is not nil.
func takeHostLock(role string, stop func(path string, pid int) error, wait time.Duration) (*upLock, error) {
	path, err := hostLockPath()
	if err != nil {
		return nil, fmt.Errorf("host lock: %w", err)
	}
	f, err := openUpLockFile(path)
	if err != nil {
		if hostLockUnavailable(err) {
			return &upLock{}, nil
		}
		return nil, fmt.Errorf("cannot tell whether meshvpn up is running (run as root / administrator): open host lock: %w", err)
	}
	fail := func(err error) (*upLock, error) {
		_ = f.Close()
		return nil, err
	}
	deadline := time.Now().Add(wait)
	stopped := 0
	for {
		ok, err := tryLockUpFile(f)
		if err != nil {
			return fail(fmt.Errorf("host lock: %w", err))
		}
		if ok {
			if err := writeHostRecord(f, role); err != nil {
				_ = unlockUpFile(f)
				return fail(fmt.Errorf("host lock: %w", err))
			}
			return &upLock{file: f}, nil
		}
		holder, pid := readHostRecord(f)
		if holder == hostRoleUp {
			if stop == nil {
				return fail(errUpRunning)
			}
			if stopped != pid {
				switch err := stop(path, pid); {
				case err == nil:
					stopped = pid
				case !errors.Is(err, errStaleHolder):
					return fail(err)
				}
			}
		}
		if time.Now().After(deadline) {
			return fail(fmt.Errorf("meshvpn %s (pid %d) did not release the host lock %s within %v; "+
				"stop it (systemctl stop meshvpn, or kill -KILL %d: the kill switch stays), then run `meshvpn down` again",
				holder, pid, path, wait, pid))
		}
		time.Sleep(hostLockPoll)
	}
}

func writeHostRecord(f *os.File, role string) error {
	if err := f.Truncate(0); err != nil {
		return err
	}
	_, err := f.WriteAt(fmt.Appendf(nil, "%s %d\n", role, os.Getpid()), hostRecordOffset)
	return err
}

// readHostRecord returns "" and 0 when there is no readable record.
func readHostRecord(f *os.File) (role string, pid int) {
	b := make([]byte, 64)
	n, err := f.ReadAt(b, hostRecordOffset)
	if err != nil && !errors.Is(err, io.EOF) {
		return "", 0
	}
	if _, err := fmt.Sscanf(string(b[:n]), "%s %d\n", &role, &pid); err != nil || pid <= 0 {
		return "", 0
	}
	return role, pid
}

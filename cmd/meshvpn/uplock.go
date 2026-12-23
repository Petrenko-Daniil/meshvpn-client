package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

const upLockFileName = "up.lock"

var errUpRunning = errors.New("meshvpn up is already running")

type upLock struct {
	file *os.File
}

func (l *upLock) release() {
	if l == nil || l.file == nil {
		return
	}
	_ = unlockUpFile(l.file)
	_ = l.file.Close()
	l.file = nil
}

func upLockPath(stateDir string) string {
	return filepath.Join(stateDir, upLockFileName)
}

// acquireUpLock takes the exclusive non-blocking instance lock shared by
// `meshvpn up` and `meshvpn down`, creating the state directory and the lock
// file if they are absent: a check that creates nothing would let a first `up`
// lock the file while `down` removes its kill switch.
// The kernel drops the lock automatically if the process exits or crashes, so
// leftovers from a dead process never block recovery via `meshvpn down`.
func acquireUpLock(stateDir string) (*upLock, error) {
	f, err := openUpLockFile(upLockPath(stateDir))
	if err != nil {
		return nil, fmt.Errorf("open up lock: %w", err)
	}
	ok, err := tryLockUpFile(f)
	if err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("lock up state: %w", err)
	}
	if !ok {
		_ = f.Close()
		return nil, errUpRunning
	}
	return &upLock{file: f}, nil
}

func upRunningForDownError(stateDir string) error {
	if pid := liveStatusPID(stateDir); pid > 0 {
		return fmt.Errorf("meshvpn up is still running (pid %d); stop it first (systemctl stop meshvpn / meshvpn service stop / SIGTERM), or pass --force to stop it and tear down", pid)
	}
	return errors.New("meshvpn up is still running; stop it first (systemctl stop meshvpn / meshvpn service stop / SIGTERM), or pass --force to stop it and tear down")
}

func upRunningForUpError(stateDir string) error {
	if pid := liveStatusPID(stateDir); pid > 0 {
		return fmt.Errorf("another meshvpn up process is already running (pid %d)", pid)
	}
	return errors.New("another meshvpn up process is already running")
}

func liveStatusPID(stateDir string) int {
	rep, err := readStatus(stateDir, time.Now().UTC(), processAlive)
	if err != nil || !rep.Running || rep.PID <= 0 {
		return 0
	}
	return rep.PID
}

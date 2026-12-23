//go:build windows

package main

import (
	"fmt"
	"path/filepath"
)

func defaultHostLockPath() (string, error) {
	return filepath.Join(dataDir(), "killswitch.lock"), nil
}

func hostLockUnavailable(error) bool { return false }

// stopUpProcess refuses: Windows has no SIGTERM for another process, and
// killing it would make the service manager restart it.
func stopUpProcess(_ string, pid int) error {
	return fmt.Errorf("meshvpn up is still running (pid %d) and --force cannot stop it on Windows: "+
		"run `meshvpn service stop` (for a console `up` press Ctrl+C, or `taskkill /F /PID %d`), "+
		"then `meshvpn down` (nothing was changed)", pid, pid)
}

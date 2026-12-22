//go:build !windows

package session

import "os"

func ensureStateDir(dir string) error {
	return os.MkdirAll(dir, 0o700)
}

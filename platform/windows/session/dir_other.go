//go:build !windows

package session

import "os"

func ensureStateDir(dir string) error {
	return os.MkdirAll(dir, 0o700)
}

func createTempPrivateFile(dir, prefix string) (*os.File, error) {
	return os.CreateTemp(dir, prefix+"*")
}

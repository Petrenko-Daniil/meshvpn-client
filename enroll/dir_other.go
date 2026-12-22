//go:build !windows

package enroll

import "os"

func ensureStateDir(dir string) error {
	return os.MkdirAll(dir, dirPerm)
}

func createPrivateFile(path string, perm os.FileMode) (*os.File, error) {
	return os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, perm) //nolint:gosec // controlled path in state dir
}

func openPrivateLockFile(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_RDWR|os.O_CREATE, filePerm) //nolint:gosec // fixed name in the state dir
}

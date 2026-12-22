//go:build !windows

package enroll

import "os"

func ensureStateDir(dir string) error {
	return os.MkdirAll(dir, dirPerm)
}

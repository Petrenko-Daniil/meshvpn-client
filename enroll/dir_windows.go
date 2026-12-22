//go:build windows

package enroll

import (
	"os"

	"meshvpn.local/client/platform/windows/service"
)

func ensureStateDir(dir string) error {
	return service.EnsurePrivateDir(dir)
}

func createPrivateFile(path string, _ os.FileMode) (*os.File, error) {
	return service.CreatePrivateFile(path)
}

func openPrivateLockFile(path string) (*os.File, error) {
	return service.OpenPrivateFile(path)
}

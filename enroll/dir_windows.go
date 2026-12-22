//go:build windows

package enroll

import "meshvpn.local/client/platform/windows/service"

func ensureStateDir(dir string) error {
	return service.EnsurePrivateDir(dir)
}

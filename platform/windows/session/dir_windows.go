//go:build windows

package session

import "meshvpn.local/client/platform/windows/service"

func ensureStateDir(dir string) error {
	return service.EnsurePrivateDir(dir)
}

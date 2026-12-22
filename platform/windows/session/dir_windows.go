//go:build windows

package session

import (
	"crypto/rand"
	"encoding/hex"
	"os"
	"path/filepath"

	"meshvpn.local/client/platform/windows/service"
)

func ensureStateDir(dir string) error {
	return service.EnsurePrivateDir(dir)
}

func createTempPrivateFile(dir, prefix string) (*os.File, error) {
	var rnd [8]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return nil, err
	}
	return service.CreatePrivateFile(filepath.Join(dir, prefix+hex.EncodeToString(rnd[:])))
}

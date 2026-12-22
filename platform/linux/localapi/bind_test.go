//go:build linux

package localapi

import (
	"os"
	"path/filepath"
	"testing"
)

// The socket must be private from the moment it exists, without help from the
// process umask.
func TestBindRestricted(t *testing.T) {
	path := filepath.Join(t.TempDir(), "s")
	ln, err := bindRestricted(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	info, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	if perm := info.Mode().Perm(); perm&^0o600 != 0 {
		t.Fatalf("mode right after bind = %#o, want at most 0600", perm)
	}
}

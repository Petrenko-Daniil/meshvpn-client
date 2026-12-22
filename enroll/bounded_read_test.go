package enroll

import (
	"os"
	"path/filepath"
	"testing"
)

// Files read back from the state directory or from an invite file are capped
// so that a hostile or corrupted file cannot make the client allocate without
// limit. The oversized files here are sparse (Truncate), so the tests do not
// write megabytes to disk.

func TestReadFileBoundedRejectsOversized(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "f")
	if err := os.WriteFile(path, []byte("abc"), 0o600); err != nil {
		t.Fatal(err)
	}
	b, err := readFileBounded(path, 3)
	if err != nil || string(b) != "abc" {
		t.Fatalf("file at limit: got %q, %v", b, err)
	}
	if _, err := readFileBounded(path, 2); err == nil {
		t.Fatal("file one byte over limit was accepted")
	}
	if _, err := readFileBounded(filepath.Join(dir, "missing"), 3); !os.IsNotExist(err) {
		t.Fatalf("missing file: want os.ErrNotExist, got %v", err)
	}
}

func TestOversizedStateFileRejected(t *testing.T) {
	dir := t.TempDir()
	st := NewStore(dir)
	if err := os.WriteFile(st.StatePath(), nil, filePerm); err != nil {
		t.Fatal(err)
	}
	if err := os.Truncate(st.StatePath(), maxStateFileBytes+1); err != nil {
		t.Fatal(err)
	}
	if _, err := st.LoadState(); err == nil {
		t.Fatal("LoadState accepted a state.json over the size limit")
	}
}

func TestOversizedBundleFileRejected(t *testing.T) {
	dir := t.TempDir()
	st := NewStore(dir)
	if err := os.WriteFile(st.BundlePath(), nil, filePerm); err != nil {
		t.Fatal(err)
	}
	if err := os.Truncate(st.BundlePath(), maxBundleFileBytes+1); err != nil {
		t.Fatal(err)
	}
	if _, err := st.LoadActiveBundleRaw(); err == nil {
		t.Fatal("LoadActiveBundleRaw accepted a bundle over the size limit")
	}
}

func TestOversizedKeyFileRejected(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(KeyPath(dir), nil, filePerm); err != nil {
		t.Fatal(err)
	}
	if err := os.Truncate(KeyPath(dir), maxKeyFileBytes+1); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadKey(dir); err == nil {
		t.Fatal("LoadKey accepted a key file over the size limit")
	}
}

func TestOversizedInviteFileRejected(t *testing.T) {
	path := filepath.Join(t.TempDir(), "invite.json")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Truncate(path, maxInviteFileBytes+1); err != nil {
		t.Fatal(err)
	}
	if _, err := ParseInvite(path); err == nil {
		t.Fatal("ParseInvite accepted an invite file over the size limit")
	}
}

func TestOversizedTunnelInfoRejected(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, tunnelInfoFile)
	if err := os.WriteFile(path, nil, filePerm); err != nil {
		t.Fatal(err)
	}
	if err := os.Truncate(path, maxTunnelFileBytes+1); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadTunnelInfo(dir); err == nil {
		t.Fatal("LoadTunnelInfo accepted a file over the size limit")
	}
}

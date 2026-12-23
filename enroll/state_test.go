package enroll

import (
	"bytes"
	"context"
	"encoding/hex"
	"os"
	"strings"
	"testing"
	"time"
)

func TestLoadStateValidatesBundleMeta(t *testing.T) {
	validHash := strings.Repeat("aa", 32)
	validState := func() *State {
		return &State{
			Version:   stateFileVersion,
			NetworkID: strings.Repeat("11", 32),
			DeviceID:  hex.EncodeToString([]byte("dev-1")),
			Bundle: &BundleMeta{
				Seq:        1,
				BundleHash: validHash,
				ChainHead:  validHash,
				ChainPath:  []string{validHash},
			},
		}
	}

	cases := []struct {
		name   string
		mutate func(*State)
	}{
		{
			name:   "bad_bundle_hash",
			mutate: func(s *State) { s.Bundle.BundleHash = "not-hex" },
		},
		{
			name:   "empty_chain_path",
			mutate: func(s *State) { s.Bundle.ChainPath = nil },
		},
		{
			name:   "bad_chain_path_entry",
			mutate: func(s *State) { s.Bundle.ChainPath = []string{"abcd"} },
		},
		{
			name:   "bad_ops_digest",
			mutate: func(s *State) { s.Bundle.OpsDigest = "xyz" },
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			st := NewStore(t.TempDir())
			s := validState()
			tc.mutate(s)
			if err := st.SaveState(s); err != nil {
				t.Fatal(err)
			}
			if _, err := st.LoadState(); err == nil {
				t.Fatalf("LoadState accepted %s", tc.name)
			}
		})
	}
}

func TestVerifyAndInstallRollsBackBundleOnSaveStateError(t *testing.T) {
	mgr, w, pub, _, _ := enrolledTwoAuthorities(t)
	st := mgr.Store
	s, err := st.LoadState()
	if err != nil {
		t.Fatal(err)
	}
	key, err := LoadKey(st.Dir())
	if err != nil {
		t.Fatal(err)
	}
	origRaw, err := st.LoadActiveBundleRaw()
	if err != nil {
		t.Fatal(err)
	}
	// Replace state.json with a directory so SaveState fails at Rename.
	if err := os.Remove(st.StatePath()); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(st.StatePath(), dirPerm); err != nil {
		t.Fatal(err)
	}
	b2 := w.makeBundle(t, bundleOpts{seq: 2, devicePub: pub, entryIPByte: 12})
	if _, err := st.VerifyAndInstall(b2, s, key, nil, 0); err == nil {
		t.Fatal("expected VerifyAndInstall error when SaveState fails")
	}
	gotRaw, err := st.LoadActiveBundleRaw()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(gotRaw, origRaw) {
		t.Fatal("bundle.cbor was not rolled back after SaveState failed")
	}
}

func TestVerifyAndInstallHoldsStoreLock(t *testing.T) {
	mgr, w, pub, _, _ := enrolledTwoAuthorities(t)
	st := mgr.Store
	s1, err := st.LoadState()
	if err != nil {
		t.Fatal(err)
	}
	key, err := LoadKey(st.Dir())
	if err != nil {
		t.Fatal(err)
	}
	b2 := w.makeBundle(t, bundleOpts{seq: 2, devicePub: pub, entryIPByte: 12})
	b3 := w.makeBundle(t, bundleOpts{seq: 3, devicePub: pub, entryIPByte: 13})

	// Simulate another process (CLI or daemon) holding the store lock.
	unlock, err := NewStore(st.Dir()).Lock()
	if err != nil {
		t.Fatal(err)
	}
	released := false
	defer func() {
		if !released {
			unlock()
		}
	}()

	done := make(chan error, 1)
	go func() {
		_, err := st.VerifyAndInstall(b2, s1, key, nil, 0)
		done <- err
	}()

	select {
	case err := <-done:
		t.Fatalf("VerifyAndInstall proceeded while store lock was held (err=%v)", err)
	case <-time.After(100 * time.Millisecond):
	}

	// Simulate the lock holder committing b3 to bundle.cbor before state.json
	// becomes unwritable; once VerifyAndInstall acquires the lock it must read
	// b3 as prevRaw and preserve it on rollback instead of restoring b1.
	if err := writeFileAtomic(st.BundlePath(), b3, filePerm); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(st.StatePath()); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(st.StatePath(), dirPerm); err != nil {
		t.Fatal(err)
	}
	unlock()
	released = true

	select {
	case err := <-done:
		if err == nil {
			t.Fatal("expected VerifyAndInstall error when SaveState fails")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("VerifyAndInstall never completed after store lock was released")
	}
	gotRaw, err := st.LoadActiveBundleRaw()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(gotRaw, b3) {
		t.Fatal("VerifyAndInstall rollback did not preserve bundle written by lock holder")
	}
}

func TestVerifyAndInstallRemovesNewBundleOnSaveStateError(t *testing.T) {
	w := newTestWorld(t)
	dir := t.TempDir()
	pub, err := GenerateKey(dir, false)
	if err != nil {
		t.Fatal(err)
	}
	key, err := LoadKey(dir)
	if err != nil {
		t.Fatal(err)
	}
	st := NewStore(dir).WithClock(func() time.Time { return w.baseTime.Add(time.Minute) })
	s := &State{
		Version:   stateFileVersion,
		NetworkID: hex.EncodeToString(w.netID[:]),
		DeviceID:  hex.EncodeToString(w.deviceID),
	}
	if err := os.Mkdir(st.StatePath(), dirPerm); err != nil {
		t.Fatal(err)
	}
	b1 := w.makeBundle(t, bundleOpts{seq: 1, devicePub: pub, entryIPByte: 11})
	if _, err := st.VerifyAndInstall(b1, s, key, nil, 0); err == nil {
		t.Fatal("expected VerifyAndInstall error when SaveState fails")
	}
	if _, err := os.Stat(st.BundlePath()); !os.IsNotExist(err) {
		t.Fatalf("bundle.cbor left behind after initial SaveState failed: %v", err)
	}
}

func TestLoadActiveVerifiedRejectsRollbackAndHashMismatch(t *testing.T) {
	mgr, w, pub, _, _ := enrolledTwoAuthorities(t)
	st := mgr.Store
	s1, err := st.LoadState()
	if err != nil {
		t.Fatal(err)
	}
	raw1, err := st.LoadActiveBundleRaw()
	if err != nil {
		t.Fatal(err)
	}
	key, err := LoadKey(st.Dir())
	if err != nil {
		t.Fatal(err)
	}
	b2 := w.makeBundle(t, bundleOpts{seq: 2, devicePub: pub, entryIPByte: 12})
	if _, err := st.VerifyAndInstall(b2, s1, key, nil, 0); err != nil {
		t.Fatal(err)
	}

	// Replace bundle.cbor with older signed seq 1 while state.json is at seq 2.
	if err := writeFileAtomic(st.BundlePath(), raw1, filePerm); err != nil {
		t.Fatal(err)
	}
	if _, err := st.LoadActiveVerified(); err == nil {
		t.Fatal("LoadActiveVerified accepted rolled-back bundle seq 1 when state is seq 2")
	}

	// Restore seq 2 bundle.cbor, then corrupt state.json's BundleHash at seq 2.
	if err := writeFileAtomic(st.BundlePath(), b2, filePerm); err != nil {
		t.Fatal(err)
	}
	s2, err := st.LoadState()
	if err != nil {
		t.Fatal(err)
	}
	s2.Bundle.BundleHash = strings.Repeat("ff", 32)
	if err := st.SaveState(s2); err != nil {
		t.Fatal(err)
	}
	if _, err := st.LoadActiveVerified(); err == nil {
		t.Fatal("LoadActiveVerified accepted bundle with mismatched bundle_hash at same seq")
	}
}

func TestInstallLockedRejectsCorruptState(t *testing.T) {
	mgr, w, pub, _, _ := enrolledTwoAuthorities(t)
	stale, err := mgr.Store.LoadState()
	if err != nil {
		t.Fatal(err)
	}
	key, err := LoadKey(mgr.Store.Dir())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(mgr.Store.StatePath(), []byte("{corrupt"), filePerm); err != nil {
		t.Fatal(err)
	}
	b2 := w.makeBundle(t, bundleOpts{seq: 2, devicePub: pub, entryIPByte: 12})
	if _, err := mgr.installLocked(context.Background(), b2, stale, key, nil, nil, false); err == nil {
		t.Fatal("installLocked ignored corrupt state.json and fell back to stale state")
	}
}

func TestImportFileWithPinPreservesExistingState(t *testing.T) {
	mgr, w, pub, _, _ := enrolledTwoAuthorities(t)
	b2 := w.makeBundle(t, bundleOpts{seq: 2, devicePub: pub, entryIPByte: 12})
	p := t.TempDir() + "/b2.cbor"
	if err := os.WriteFile(p, b2, 0o600); err != nil {
		t.Fatal(err)
	}
	s, err := mgr.Store.LoadState()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.ImportFileWithPin(p, s.NetworkID, s.DeviceID); err != nil {
		t.Fatal(err)
	}
	got, err := mgr.Store.LoadState()
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Authorities) != len(s.Authorities) {
		t.Fatalf("authorities lost: got %d, want %d", len(got.Authorities), len(s.Authorities))
	}
}

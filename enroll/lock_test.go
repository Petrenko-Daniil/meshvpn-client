package enroll

import (
	"context"
	"testing"
	"time"
)

// TestInstallUsesStateUnderLock: an update that loaded state.json before
// another process installed a newer bundle must not roll it back.
func TestInstallUsesStateUnderLock(t *testing.T) {
	mgr, w, pub, _, _ := enrolledTwoAuthorities(t)
	stale, err := mgr.Store.LoadState() // seq 1
	if err != nil {
		t.Fatal(err)
	}
	key, err := LoadKey(mgr.Store.Dir())
	if err != nil {
		t.Fatal(err)
	}
	b3 := w.makeBundle(t, bundleOpts{seq: 3, devicePub: pub, entryIPByte: 13})
	if _, err := mgr.installLocked(context.Background(), b3, stale, key, nil, nil, false); err != nil {
		t.Fatal(err)
	}
	b2 := w.makeBundle(t, bundleOpts{seq: 2, devicePub: pub, entryIPByte: 12})
	if _, err := mgr.installLocked(context.Background(), b2, stale, key, nil, nil, false); err == nil {
		t.Fatal("seq 2 installed over seq 3 from a stale state")
	}
	if v, err := mgr.Store.LoadActiveVerified(); err != nil || v.Verified.Bundle.Seq != 3 {
		t.Fatalf("active bundle: %v %v", v, err)
	}
}

// TestStoreLockExcludes: a second Lock waits for the first.
func TestStoreLockExcludes(t *testing.T) {
	st := NewStore(t.TempDir())
	unlock, err := st.Lock()
	if err != nil {
		t.Fatal(err)
	}
	got := make(chan struct{})
	go func() {
		u2, err := NewStore(st.Dir()).Lock()
		if err == nil {
			u2()
		}
		close(got)
	}()
	select {
	case <-got:
		t.Fatal("second lock taken while the first is held")
	case <-time.After(100 * time.Millisecond):
	}
	unlock()
	select {
	case <-got:
	case <-time.After(5 * time.Second):
		t.Fatal("second lock never taken")
	}
}

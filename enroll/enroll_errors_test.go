package enroll

import (
	"context"
	"encoding/hex"
	"errors"
	"os"
	"strings"
	"testing"
	"time"
)

// enrollInvite builds an invite for w that lists the given authorities.
func enrollInvite(w *testWorld, tok string, auths ...Authority) *Invite {
	return &Invite{
		Version:     InviteVersion,
		NetworkID:   hex.EncodeToString(w.netID[:]),
		DeviceID:    hex.EncodeToString(w.deviceID),
		BundleToken: tok,
		Authorities: auths,
	}
}

// requireNoEnrollState asserts that a failed Enroll committed nothing.
func requireNoEnrollState(t *testing.T, mgr *Manager) {
	t.Helper()
	if mgr.Store.HasState() {
		t.Fatal("failed Enroll left a state file behind")
	}
	if mgr.Store.HasActiveBundle() {
		t.Fatal("failed Enroll left an active bundle behind")
	}
}

func TestEnrollRejectsInvalidInviteBeforeTouchingDisk(t *testing.T) {
	w := newTestWorld(t)
	dir := t.TempDir()
	pub, err := GenerateKey(dir, false)
	if err != nil {
		t.Fatal(err)
	}
	_, tok := w.bundleToken(t, 0)
	srv := newTestAuthorityStub(t, w, tok, pub)

	cases := map[string]func(*Invite){
		"no authorities": func(inv *Invite) { inv.Authorities = nil },
		"bad version":    func(inv *Invite) { inv.Version = InviteVersion + 1 },
		"short network":  func(inv *Invite) { inv.NetworkID = "abcd" },
		"empty token":    func(inv *Invite) { inv.BundleToken = "" },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			inv := enrollInvite(w, tok, srv.authorityWithPinKey())
			mutate(inv)
			mgr := NewManager(dir)
			if _, err := mgr.Enroll(context.Background(), inv, false); err == nil {
				t.Fatal("Enroll accepted an invalid invite")
			}
			requireNoEnrollState(t, mgr)
		})
	}
}

func TestEnrollWithoutDeviceKeyFails(t *testing.T) {
	w := newTestWorld(t)
	dir := t.TempDir() // no GenerateKey: the device has no key yet
	_, tok := w.bundleToken(t, 0)
	// The authority needs a device public key to serve a bundle; make it in a
	// separate directory so the enrolling state dir has no key.
	pub, err := GenerateKey(t.TempDir(), false)
	if err != nil {
		t.Fatal(err)
	}
	srv := newTestAuthorityStub(t, w, tok, pub)

	mgr := NewManager(dir)
	inv := enrollInvite(w, tok, srv.authorityWithPinKey())
	if _, err := mgr.Enroll(context.Background(), inv, false); err == nil {
		t.Fatal("Enroll without a device key succeeded")
	}
	requireNoEnrollState(t, mgr)
}

func TestEnrollAllAuthoritiesDownCommitsNothing(t *testing.T) {
	w := newTestWorld(t)
	dir := t.TempDir()
	pub, err := GenerateKey(dir, false)
	if err != nil {
		t.Fatal(err)
	}
	_, tok := w.bundleToken(t, 0)
	down := newTestAuthorityStub(t, w, tok, pub)
	auth := down.authorityWithPinKey()
	down.srv.Close()

	mgr := NewManager(dir)
	mgr.Store.WithClock(func() time.Time { return w.baseTime.Add(time.Minute) })
	if _, err := mgr.Enroll(context.Background(), enrollInvite(w, tok, auth), false); err == nil {
		t.Fatal("Enroll succeeded with every authority down")
	}
	requireNoEnrollState(t, mgr)
}

func TestEnrollRejectedTokenIsAuthorityError(t *testing.T) {
	w := newTestWorld(t)
	dir := t.TempDir()
	pub, err := GenerateKey(dir, false)
	if err != nil {
		t.Fatal(err)
	}
	_, good := w.bundleToken(t, 0)
	_, wrong := w.bundleToken(t, 1)
	srv := newTestAuthorityStub(t, w, good, pub)

	mgr := NewManager(dir)
	mgr.Store.WithClock(func() time.Time { return w.baseTime.Add(time.Minute) })
	_, err = mgr.Enroll(context.Background(), enrollInvite(w, wrong, srv.authorityWithPinKey()), false)
	var ae *AuthorityError
	if !errors.As(err, &ae) {
		t.Fatalf("Enroll with rejected token: want *AuthorityError, got %v", err)
	}
	// The authority answers an unknown bundle token with 401 before it looks
	// at any bundle, so the failure must be the token, not a missing bundle.
	if ae.HTTPStatus != 401 {
		t.Fatalf("rejected token: want HTTP 401, got %+v", ae)
	}
	requireNoEnrollState(t, mgr)
}

func TestEnrollDifferentNetworkNeedsForce(t *testing.T) {
	w := newTestWorld(t)
	dir := t.TempDir()
	pub, err := GenerateKey(dir, false)
	if err != nil {
		t.Fatal(err)
	}
	_, tok := w.bundleToken(t, 0)
	srv := newTestAuthorityStub(t, w, tok, pub)
	srv.setBundle(w.makeBundle(t, bundleOpts{seq: 1, devicePub: pub, entryIPByte: 11}), 1, 0x01)
	auth := srv.authorityWithPinKey()

	mgr := NewManager(dir)
	mgr.Store.WithClock(func() time.Time { return w.baseTime.Add(time.Minute) })
	if _, err := mgr.Enroll(context.Background(), enrollInvite(w, tok, auth), false); err != nil {
		t.Fatalf("first Enroll: %v", err)
	}
	before, err := mgr.Store.LoadState()
	if err != nil {
		t.Fatal(err)
	}

	other := enrollInvite(w, tok, auth)
	other.NetworkID = strings.Repeat("ee", 32)
	_, err = mgr.Enroll(context.Background(), other, false)
	if !errors.Is(err, ErrAlreadyEnrolled) {
		t.Fatalf("Enroll to another network: want ErrAlreadyEnrolled, got %v", err)
	}
	after, err := mgr.Store.LoadState()
	if err != nil {
		t.Fatal(err)
	}
	if after.NetworkID != before.NetworkID || after.DeviceID != before.DeviceID {
		t.Fatalf("refused Enroll changed identity: before=%s/%s after=%s/%s",
			before.NetworkID, before.DeviceID, after.NetworkID, after.DeviceID)
	}
}

func TestEnrollUnreadableStateNeedsForce(t *testing.T) {
	w := newTestWorld(t)
	dir := t.TempDir()
	pub, err := GenerateKey(dir, false)
	if err != nil {
		t.Fatal(err)
	}
	_, tok := w.bundleToken(t, 0)
	srv := newTestAuthorityStub(t, w, tok, pub)
	srv.setBundle(w.makeBundle(t, bundleOpts{seq: 1, devicePub: pub, entryIPByte: 11}), 1, 0x01)

	mgr := NewManager(dir)
	mgr.Store.WithClock(func() time.Time { return w.baseTime.Add(time.Minute) })
	if err := os.WriteFile(mgr.Store.StatePath(), []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}

	inv := enrollInvite(w, tok, srv.authorityWithPinKey())
	if _, err := mgr.Enroll(context.Background(), inv, false); err == nil || !strings.Contains(err.Error(), "unreadable") {
		t.Fatalf("Enroll over unreadable state without force: want 'unreadable' error, got %v", err)
	}
	raw, err := os.ReadFile(mgr.Store.StatePath())
	if err != nil || string(raw) != "{not json" {
		t.Fatalf("refused Enroll touched the unreadable state file: %q, %v", raw, err)
	}

	res, err := mgr.Enroll(context.Background(), inv, true)
	if err != nil {
		t.Fatalf("Enroll with force over unreadable state: %v", err)
	}
	if res.Seq != 1 {
		t.Fatalf("forced Enroll seq = %d, want 1", res.Seq)
	}
}

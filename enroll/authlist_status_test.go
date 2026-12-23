package enroll

import (
	"bytes"
	"context"
	"slices"
	"testing"

	"meshvpn.local/core/chain"
	"meshvpn.local/core/crypto"
	"meshvpn.local/core/hlc"
)

// revokeKey appends a full-mode RemoveKey of kid to the world's chain.
func (w *testWorld) revokeKey(t testing.TB, kid chain.KeyID) {
	t.Helper()
	aum := &chain.AUM{
		Version: 1,
		Kind:    chain.KindRemoveKey,
		Prev:    bytes.Clone(w.chainHead[:]),
		KeyID:   bytes.Clone(kid[:]),
		Revoke:  &chain.RevokeSpec{Mode: chain.RevokeFull},
		Created: hlc.New(w.baseTime.UnixMilli(), 0).Uint64(),
	}
	if err := aum.Sign(w.root); err != nil {
		t.Fatal(err)
	}
	raw, err := aum.Encode()
	if err != nil {
		t.Fatal(err)
	}
	head, err := aum.Hash()
	if err != nil {
		t.Fatal(err)
	}
	w.aums = append(slices.Clone(w.aums), raw)
	w.chainHead = head
}

func adminKeyID(t testing.TB, admin crypto.PrivateKey) chain.KeyID {
	t.Helper()
	pub := admin.Public()
	return chain.KeyIDOf(chain.KeyTypeEd25519, pub[:])
}

func TestAuthorityListStatusNoListIsInvite(t *testing.T) {
	st := NewStore(t.TempDir())
	if got := st.AuthorityListStatus(nil); got.Source != "invite" || len(got.Addresses) != 0 {
		t.Fatalf("nil state: %+v", got)
	}

	lw := newListWorld(t)
	a := lw.stub(t)
	a.setBundle(lw.bundle(t, 1, nil), 1, 1)
	lw.enroll(t, a.authorityWithPinKey())
	s, _ := lw.state(t)
	got := lw.mgr.Store.AuthorityListStatus(s)
	if got.Source != "invite" || len(got.Addresses) != 1 || got.Fallback != 0 || got.Rejected {
		t.Fatalf("invite only: %+v", got)
	}
}

func TestAuthorityListStatusSignedListUnconfirmed(t *testing.T) {
	lw := newListWorld(t)
	old, next := lw.stub(t), lw.stub(t)
	list := lw.w.listOp(t, lw.admin, lw.w.baseTime, next.nodeID, next.pubKey, next.srv.URL)
	old.setBundle(lw.bundle(t, 1, list), 1, 1)
	lw.enroll(t, old.authorityWithPinKey())

	s, _ := lw.state(t)
	got := lw.mgr.Store.AuthorityListStatus(s)
	if got.Source != "signed list" || got.Confirmed || got.Rejected {
		t.Fatalf("unconfirmed list: %+v", got)
	}
	if len(got.Addresses) != 1 || got.Addresses[0].URL != next.srv.URL {
		t.Fatalf("addresses = %+v, want the listed one", got.Addresses)
	}
	if got.Fallback != 1 {
		t.Fatalf("fallback = %d, want the invite's one", got.Fallback)
	}
}

func TestAuthorityListStatusUnusableListIsRejected(t *testing.T) {
	lw := newListWorld(t)
	a := lw.stub(t)
	a.setBundle(lw.bundle(t, 1, nil), 1, 1)
	lw.enroll(t, a.authorityWithPinKey())
	s, _ := lw.state(t)
	s.AuthorityList = &StoredList{Op: []byte("garbage"), Confirmed: true}
	if err := lw.mgr.Store.SaveState(s); err != nil {
		t.Fatal(err)
	}
	got := lw.mgr.Store.AuthorityListStatus(s)
	if got.Source != "invite" || !got.Rejected || !got.Unusable || got.SignerRevoked {
		t.Fatalf("unusable list: %+v", got)
	}
	if len(got.Addresses) != 1 {
		t.Fatalf("addresses = %d, want the invite's one", len(got.Addresses))
	}
}

func TestAuthorityListStatusPreviousListSource(t *testing.T) {
	lw := newListWorld(t)
	next := lw.stub(t)
	list := lw.w.listOp(t, lw.admin, lw.w.baseTime, next.nodeID, next.pubKey, next.srv.URL)
	a := lw.stub(t)
	a.setBundle(lw.bundle(t, 1, nil), 1, 1)
	lw.enroll(t, a.authorityWithPinKey())
	s, _ := lw.state(t)
	s.AuthorityList = &StoredList{Op: []byte("garbage"), Prev: list}
	if err := lw.mgr.Store.SaveState(s); err != nil {
		t.Fatal(err)
	}
	got := lw.mgr.Store.AuthorityListStatus(s)
	if got.Source != "previous list" || !got.Rejected || len(got.Addresses) != 1 || got.Addresses[0].URL != next.srv.URL {
		t.Fatalf("previous list: %+v", got)
	}
}

func TestAuthorityListStatusRevokedSigner(t *testing.T) {
	lw := newListWorld(t)
	next := lw.stub(t)
	list := lw.w.listOp(t, lw.admin, lw.w.baseTime, next.nodeID, next.pubKey, next.srv.URL)
	next.setBundle(lw.bundle(t, 1, list), 1, 1)
	lw.enroll(t, next.authorityWithPinKey())
	s, _ := lw.state(t)
	if got := lw.mgr.Store.AuthorityListStatus(s); got.Rejected || got.Source != "signed list" {
		t.Fatalf("before revoke: %+v", got)
	}

	lw.w.revokeKey(t, adminKeyID(t, lw.admin))
	next.setBundle(lw.bundle(t, 2, nil), 2, 2)
	if _, err := lw.mgr.Update(context.Background()); err != nil {
		t.Fatal(err)
	}
	s, _ = lw.state(t)
	got := lw.mgr.Store.AuthorityListStatus(s)
	if !got.SignerRevoked || !got.Rejected || got.Unusable {
		t.Fatalf("revoked signer: %+v", got)
	}
	if got.Source != "signed list" {
		t.Fatalf("revoked signer source = %q, want the stored list still in use", got.Source)
	}
}

func TestAuthorityListStatusNoActiveBundleKeepsRawRules(t *testing.T) {
	// Without an installed chain nothing can be filtered or revoked; the
	// list is judged on its own content only.
	st := NewStore(t.TempDir())
	s := &State{AuthorityList: &StoredList{Op: []byte("garbage")}}
	got := st.AuthorityListStatus(s)
	if !got.Rejected || got.SignerRevoked {
		t.Fatalf("no chain: %+v", got)
	}
}

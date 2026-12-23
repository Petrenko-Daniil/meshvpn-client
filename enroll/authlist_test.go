package enroll

import (
	"bytes"
	"context"
	"encoding/hex"
	"log/slog"
	"net"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"meshvpn.local/core/cbor"
	"meshvpn.local/core/chain"
	"meshvpn.local/core/crypto"
	"meshvpn.local/core/hlc"
	"meshvpn.local/core/oplog"
)

// addListAdmin extends the world's chain with an admin allowed to publish the
// authority list.
func (w *testWorld) addListAdmin(t testing.TB) crypto.PrivateKey {
	t.Helper()
	admin, err := crypto.NewKeyFromSeed(bytes.Repeat([]byte{0x44}, crypto.SeedSize))
	if err != nil {
		t.Fatal(err)
	}
	pub := admin.Public()
	aum := &chain.AUM{
		Version: 1,
		Kind:    chain.KindAddKey,
		Prev:    bytes.Clone(w.chainHead[:]),
		Key: &chain.KeyDef{
			Type: chain.KeyTypeEd25519, Public: pub[:], Role: chain.RoleAdmin,
			Weight: 10, Scopes: []string{"network:write"}, Label: "list-admin",
		},
		Created: hlc.New(w.baseTime.Add(-time.Hour).UnixMilli(), 0).Uint64(),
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
	return admin
}

func (w *testWorld) listOp(t testing.TB, admin crypto.PrivateKey, at time.Time, nodeID, signKey []byte, url string) []byte {
	t.Helper()
	entries, err := cbor.Marshal([]oplog.AuthorityEntry{{
		NodeID: nodeID, SignKey: signKey, URLs: []oplog.AuthorityURL{{URL: url}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	pub := admin.Public()
	kid := chain.KeyIDOf(chain.KeyTypeEd25519, pub[:])
	op := &oplog.Op{
		Version: 1, Network: w.netID[:], Seq: 1, TrustHead: w.chainHead[:],
		Time:   hlc.New(at.UnixMilli(), 0).Uint64(),
		Author: oplog.SignerID{Key: kid[:]},
		Body: oplog.OpBody{
			Entity: oplog.EntityRef{Type: oplog.EntityAuthorityList, ID: w.netID[:]},
			Action: oplog.ActionPut,
			Fields: map[uint64]cbor.RawMessage{oplog.AuthorityListEntries: entries},
		},
	}
	if err := op.Sign(admin); err != nil {
		t.Fatal(err)
	}
	raw, err := op.Encode()
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

type listWorld struct {
	w     *testWorld
	admin crypto.PrivateKey
	pub   crypto.BoxPublicKey
	tok   string
	mgr   *Manager
}

func newListWorld(t *testing.T) *listWorld {
	t.Helper()
	w := newTestWorld(t)
	admin := w.addListAdmin(t)
	dir := t.TempDir()
	pub, err := GenerateKey(dir, false)
	if err != nil {
		t.Fatal(err)
	}
	_, tok := w.bundleToken(t, 0)
	mgr := NewManager(dir)
	mgr.Store.WithClock(func() time.Time { return w.baseTime.Add(time.Minute) })
	return &listWorld{w: w, admin: admin, pub: pub, tok: tok, mgr: mgr}
}

func (lw *listWorld) stub(t *testing.T) *testAuthorityStub {
	return newTestAuthorityStub(t, lw.w, lw.tok, lw.pub)
}

func (lw *listWorld) bundle(t *testing.T, seq uint64, list []byte) []byte {
	return lw.w.makeBundle(t, bundleOpts{seq: seq, devicePub: lw.pub, list: list})
}

func (lw *listWorld) enroll(t *testing.T, a Authority) *UpdateResult {
	t.Helper()
	res, err := lw.mgr.Enroll(context.Background(), &Invite{
		Version: InviteVersion, NetworkID: hex.EncodeToString(lw.w.netID[:]),
		DeviceID: hex.EncodeToString(lw.w.deviceID), BundleToken: lw.tok,
		Authorities: []Authority{a},
	}, false)
	if err != nil {
		t.Fatalf("Enroll: %v", err)
	}
	return res
}

func (lw *listWorld) state(t *testing.T) (*State, []string) {
	t.Helper()
	s, err := lw.mgr.Store.LoadState()
	if err != nil {
		t.Fatal(err)
	}
	var urls []string
	for _, a := range lw.mgr.Store.Authorities(s) {
		urls = append(urls, a.URL)
	}
	return s, urls
}

func TestAuthorityListAdoptFallbackConfirm(t *testing.T) {
	lw := newListWorld(t)
	old, next := lw.stub(t), lw.stub(t)
	list := lw.w.listOp(t, lw.admin, lw.w.baseTime, next.nodeID, next.pubKey, next.srv.URL)

	old.setBundle(lw.bundle(t, 1, list), 1, 1)
	lw.enroll(t, old.authorityWithPinKey())
	s, urls := lw.state(t)
	if s.AuthorityList == nil || s.AuthorityList.Confirmed || !slices.Equal(urls, []string{next.srv.URL, old.srv.URL}) {
		t.Fatalf("after enroll: list=%+v urls=%v", s.AuthorityList, urls)
	}

	// The listed authority fails: the invite's one still serves.
	next.setMode("http_500")
	old.setBundle(lw.bundle(t, 2, list), 2, 2)
	res, err := lw.mgr.Update(context.Background())
	if err != nil || res.AuthorityURL != old.srv.URL {
		t.Fatalf("fallback: %+v %v", res, err)
	}

	next.setBundle(lw.bundle(t, 3, list), 3, 3)
	res, err = lw.mgr.Update(context.Background())
	if err != nil || res.AuthorityURL != next.srv.URL {
		t.Fatalf("listed: %+v %v", res, err)
	}
	s, urls = lw.state(t)
	if !s.AuthorityList.Confirmed || !slices.Equal(urls, []string{next.srv.URL}) || s.LastAuthority != next.srv.URL {
		t.Fatalf("after confirm: %+v urls=%v last=%q", s.AuthorityList, urls, s.LastAuthority)
	}

	// A newer list keeps the confirmed one as its fallback; an older one is
	// reported and ignored, and the bundle is installed.
	typo := lw.w.listOp(t, lw.admin, lw.w.baseTime.Add(time.Second), next.nodeID, next.pubKey, "https://127.0.0.1:1")
	next.setBundle(lw.bundle(t, 4, typo), 4, 4)
	if _, err := lw.mgr.Update(context.Background()); err != nil {
		t.Fatal(err)
	}
	s, urls = lw.state(t)
	if s.AuthorityList.Confirmed || !slices.Equal(urls, []string{"https://127.0.0.1:1", next.srv.URL}) {
		t.Fatalf("after typo: %+v urls=%v", s.AuthorityList, urls)
	}
	inst, err := lw.mgr.ImportBytes(context.Background(), lw.bundle(t, 5, list))
	if err != nil {
		t.Fatalf("older list: %+v %v", inst, err)
	}
	if inst.ListError == nil || !strings.Contains(inst.ListError.Error(), "stale_list") || inst.Seq != 5 {
		t.Fatalf("older list: seq=%d err=%v", inst.Seq, inst.ListError)
	}
	s, _ = lw.state(t)
	if !bytes.Equal(s.AuthorityList.Op, typo) {
		t.Fatal("older list replaced the stored one")
	}
	// The typo does not lock the device out.
	next.setBundle(lw.bundle(t, 6, nil), 6, 6)
	if res, err = lw.mgr.Update(context.Background()); err != nil || res.AuthorityURL != next.srv.URL {
		t.Fatalf("update past typo: %+v %v", res, err)
	}
}

func TestUnusableStoredListFallsBackToInvite(t *testing.T) {
	lw := newListWorld(t)
	a := lw.stub(t)
	a.setBundle(lw.bundle(t, 1, nil), 1, 1)
	lw.enroll(t, a.authorityWithPinKey())
	s, _ := lw.state(t)
	s.AuthorityList = &StoredList{Op: []byte("garbage"), Confirmed: true}
	if err := lw.mgr.Store.SaveState(s); err != nil {
		t.Fatal(err)
	}
	if _, urls := lw.state(t); !slices.Equal(urls, []string{a.srv.URL}) {
		t.Fatalf("urls = %v", urls)
	}
	a.setBundle(lw.bundle(t, 2, nil), 2, 2)
	if _, err := lw.mgr.Update(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func TestSecretPathKeptAndRedacted(t *testing.T) {
	const secret = "AbCdEfGhIjKlMnOpQrStUv" //nolint:gosec // G101: a made-up URL path
	lw := newListWorld(t)
	a := lw.stub(t)
	a.srv.Config.Handler = http.StripPrefix("/"+secret, http.HandlerFunc(a.serveHTTP))
	a.setBundle(lw.bundle(t, 1, nil), 1, 1)
	auth := a.authorityWithPinKey()
	auth.URL += "/" + secret + "/"

	var logs bytes.Buffer
	lw.mgr.Log = slog.New(slog.NewTextHandler(&logs, nil))
	res := lw.enroll(t, auth)
	if res.AuthorityURL != a.srv.URL {
		t.Fatalf("authority = %q", res.AuthorityURL)
	}

	check := func(err error, want string) {
		t.Helper()
		if err == nil || !strings.Contains(err.Error(), want) || strings.Contains(err.Error(), secret) {
			t.Fatalf("error = %v, want %q without the path", err, want)
		}
	}
	wrong := auth
	wrong.URL = a.srv.URL + "/" + secret + "-old"
	_, err := lw.mgr.Client.Health(context.Background(), Authority{URL: a.srv.URL + "/other" + secret, PinKey: auth.PinKey})
	check(err, "may be outdated")
	a.srv.Close()
	_, err = lw.mgr.Client.Health(context.Background(), wrong)
	check(err, a.srv.URL)
	_, err = lw.mgr.Update(context.Background())
	check(err, a.srv.URL)
	s, _ := lw.state(t)
	logs.Reset()
	lw.mgr.Log.Info("x", "authority", s.Authorities[0])
	if strings.Contains(logs.String()+s.Authorities[0].String(), secret) {
		t.Fatalf("log shows the path: %s", logs.String())
	}
}

func TestRoundOrder(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	m := NewManager(t.TempDir())
	m.Store.WithClock(func() time.Time { return now })
	m.shuffle = func([]Authority) {}
	as := func(urls ...string) (out []Authority) {
		for _, u := range urls {
			out = append(out, Authority{URL: u})
		}
		return out
	}
	s := &State{LastAuthority: "c", RotatedAt: now.Unix() - 60}
	for _, tc := range []struct {
		name    string
		rotated int64
		tried   []string
		want    []Authority
		rotate  bool
	}{
		{"last first", now.Unix() - 60, nil, as("c", "a", "b", "f"), false},
		{"rotation", now.Unix() - 3600, nil, as("a", "b", "c", "f"), true},
		{"first round", 0, nil, as("c", "a", "b", "f"), true},
		{"untried first", now.Unix() - 60, []string{"c", "a"}, as("b", "f", "c", "a"), false},
	} {
		s.RotatedAt, m.tried = tc.rotated, map[string]bool{}
		for _, u := range tc.tried {
			m.tried[u] = true
		}
		got, rotate := m.roundOrder(s, as("a", "b", "c"), as("f"))
		if !slices.Equal(got, tc.want) || rotate != tc.rotate {
			t.Errorf("%s: %v rotate=%t", tc.name, got, rotate)
		}
	}
}

func blockingDial(ctx context.Context, _, _ string) (net.Conn, error) {
	<-ctx.Done()
	return nil, ctx.Err()
}

func TestConnectTimeout(t *testing.T) {
	c := &AuthorityClient{ConnectTimeout: 20 * time.Millisecond}
	c.DialContext = blockingDial
	start := time.Now()
	_, err := c.Health(context.Background(), Authority{URL: "https://192.0.2.1", WebPKI: true})
	if err == nil || time.Since(start) > 5*time.Second {
		t.Fatalf("err = %v after %v", err, time.Since(start))
	}
}

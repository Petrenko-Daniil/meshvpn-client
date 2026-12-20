package enroll

import (
	"context"
	"encoding/hex"
	"strings"
	"testing"
	"time"

	"meshvpn.local/core/bundle"
	"meshvpn.local/core/hlc"
)

func TestClientPopRetryOnExpiredChallenge(t *testing.T) {
	w := newTestWorld(t)
	dir := t.TempDir()
	pub, err := GenerateKey(dir, false)
	if err != nil {
		t.Fatal(err)
	}
	_, tok := w.bundleToken(t, 0)
	stub := newTestAuthorityStub(t, w, tok, pub)
	b1 := w.makeBundle(t, bundleOpts{seq: 1, devicePub: pub, entryIPByte: 15})
	stub.setBundle(b1, 1, 0x05)
	stub.setMode("expire_once")

	inv := &Invite{
		Version:     InviteVersion,
		NetworkID:   hex.EncodeToString(w.netID[:]),
		DeviceID:    hex.EncodeToString(w.deviceID),
		BundleToken: tok,
		Authorities: []Authority{stub.authorityWithPinKey()},
	}
	mgr := NewManager(dir)
	mgr.Store.WithClock(func() time.Time { return w.baseTime.Add(time.Minute) })

	res, err := mgr.Enroll(context.Background(), inv, false)
	if err != nil {
		t.Fatalf("Enroll should retry once on pop_expired and succeed: %v", err)
	}
	if res.Seq != 1 || res.Verified == nil || res.Verified.View == nil {
		t.Fatalf("unexpected Enroll result: %+v", res)
	}
	stub.mu.Lock()
	chCnt := stub.challengeCount
	reqCnt := stub.reqCount
	stub.mu.Unlock()
	if chCnt != 2 || reqCnt != 2 {
		t.Fatalf("expected 2 challenge + 2 bundle attempts on pop_expired retry, got (%d, %d)", chCnt, reqCnt)
	}
}

func TestClientStolenTokenWithoutDeviceKeyFails(t *testing.T) {
	w := newTestWorld(t)
	victimDir := t.TempDir()
	victimPub, err := GenerateKey(victimDir, false)
	if err != nil {
		t.Fatal(err)
	}
	attackerDir := t.TempDir()
	if _, err := GenerateKey(attackerDir, false); err != nil {
		t.Fatal(err)
	}

	_, tok := w.bundleToken(t, 0)
	stub := newTestAuthorityStub(t, w, tok, victimPub)
	b1 := w.makeBundle(t, bundleOpts{seq: 1, devicePub: victimPub, entryIPByte: 19})
	stub.setBundle(b1, 1, 0x07)

	inv := &Invite{
		Version:     InviteVersion,
		NetworkID:   hex.EncodeToString(w.netID[:]),
		DeviceID:    hex.EncodeToString(w.deviceID),
		BundleToken: tok,
		Authorities: []Authority{stub.authorityWithPinKey()},
	}

	// Attacker steals invite/bundle_token but holds a different device.key:
	// cannot decrypt the pop-challenge box and never reaches a valid GetBundle.
	attackerMgr := NewManager(attackerDir)
	attackerMgr.Store.WithClock(func() time.Time { return w.baseTime.Add(time.Minute) })
	if _, err := attackerMgr.Enroll(context.Background(), inv, false); err == nil {
		t.Fatal("attacker with stolen token and wrong device key enrolled unexpectedly")
	}
	if attackerMgr.Store.HasActiveBundle() {
		t.Fatal("attacker state dir must not have an active bundle")
	}

	// Victim enrolls cleanly and opens SealedView; attacker key cannot open victim's raw bundle.
	victimMgr := NewManager(victimDir)
	victimMgr.Store.WithClock(func() time.Time { return w.baseTime.Add(time.Minute) })
	res, err := victimMgr.Enroll(context.Background(), inv, false)
	if err != nil {
		t.Fatalf("victim Enroll: %v", err)
	}
	if res.Verified.View == nil || len(res.Verified.View.Entries) != 1 {
		t.Fatalf("victim opened view = %+v", res.Verified.View)
	}
	attackerKey, err := LoadKey(attackerDir)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := victimMgr.Store.LoadActiveBundleRaw()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := bundle.Verify(raw, bundle.Recipient{
		NetworkID: w.netID[:],
		Kind:      bundle.AudienceDevice,
		ID:        w.deviceID,
		BoxKey:    attackerKey.Private[:],
	}, nil, hlc.New(w.baseTime.Add(time.Minute).UnixMilli(), 0).Uint64()); bundle.Code(err) != bundle.CodeViewOpenFailed {
		t.Fatalf("attacker opening victim SealedView = %q (%v), want view_open_failed", bundle.Code(err), err)
	}
}

func TestClientPopThroughTunnelReusesConnectionAndOpensView(t *testing.T) {
	mgr, _, _, stubs, addrs := enrolledTwoAuthorities(t)
	ti, err := NewTunnelInfo()
	if err != nil {
		t.Fatal(err)
	}
	proxy, accepted := connectProxy(t, ti.Username, ti.Password)
	ti.Proxy = proxy

	var dials dialLog
	mgr.Client.DialContext = blocked(&dials, "direct", addrs...)
	mgr.Fallback = []Channel{ti.Channel()}

	stubs[0].mu.Lock()
	chBefore := stubs[0].challengeCount
	reqBefore := stubs[0].reqCount
	stubs[0].mu.Unlock()

	res, err := mgr.Update(context.Background())
	if err != nil {
		t.Fatalf("tunnel Update: %v", err)
	}
	if res.Channel != ChannelTunnel || res.Seq != 2 || res.Verified == nil || res.Verified.View == nil {
		t.Fatalf("tunnel Update result = %+v", res)
	}

	stubs[0].mu.Lock()
	chAfter := stubs[0].challengeCount
	reqAfter := stubs[0].reqCount
	lastPop := stubs[0].lastReq.Pop
	stubs[0].mu.Unlock()

	if chAfter-chBefore != 1 || reqAfter-reqBefore != 1 || lastPop == nil {
		t.Fatalf("expected 1 challenge + 1 PoP bundle fetch through tunnel, got ch=%d req=%d pop=%v",
			chAfter-chBefore, reqAfter-reqBefore, lastPop != nil)
	}
	if *accepted != 1 {
		t.Fatalf("expected 1 reused CONNECT tunnel for challenge+bundle, got %d", *accepted)
	}
	if !strings.HasPrefix(dials.get()[0], "direct ") {
		t.Fatalf("unexpected dial log: %v", dials.get())
	}
}

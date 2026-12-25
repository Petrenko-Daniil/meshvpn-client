package androidvpn

import (
	"context"
	"encoding/hex"
	"errors"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"meshvpn.local/client/agent"
	"meshvpn.local/client/engine"
	"meshvpn.local/client/enroll"
	"meshvpn.local/client/pathconf"
	"meshvpn.local/core/crypto"
)

func TestGenerateKeyAndNoOverwrite(t *testing.T) {
	if _, err := GenerateKey("  ", false); err == nil {
		t.Fatal("expected error for empty stateDir")
	}

	stateDir := filepath.Join(t.TempDir(), "state")
	pub1, err := GenerateKey(stateDir, false)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	if len(pub1) != crypto.BoxKeySize*2 {
		t.Fatalf("pub hex len = %d, want %d", len(pub1), crypto.BoxKeySize*2)
	}

	keyPath := enroll.KeyPath(stateDir)
	info, err := os.Stat(keyPath)
	if err != nil {
		t.Fatalf("stat device.key: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("device.key perm = %o, want 0600", perm)
	}

	loaded, err := enroll.LoadKey(stateDir)
	if err != nil {
		t.Fatalf("LoadKey: %v", err)
	}
	if got := hex.EncodeToString(loaded.Public[:]); got != pub1 {
		t.Fatalf("loaded pub = %s, want %s", got, pub1)
	}

	if _, err := GenerateKey(stateDir, false); !errors.Is(err, enroll.ErrKeyExists) {
		t.Fatalf("second GenerateKey(force=false) err = %v, want ErrKeyExists", err)
	}
	loaded2, err := enroll.LoadKey(stateDir)
	if err != nil {
		t.Fatalf("LoadKey after refused overwrite: %v", err)
	}
	if hex.EncodeToString(loaded2.Public[:]) != pub1 {
		t.Fatal("existing key was modified when force=false")
	}

	pub2, err := GenerateKey(stateDir, true)
	if err != nil {
		t.Fatalf("GenerateKey(force=true): %v", err)
	}
	if pub2 == pub1 {
		t.Fatal("force=true returned the same public key")
	}
}

func TestEnrollOverLoopback(t *testing.T) {
	f := newBundleFixture(t)
	stateDir := filepath.Join(t.TempDir(), "state")

	pubHex, err := GenerateKey(stateDir, false)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	key, err := enroll.LoadKey(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	if hex.EncodeToString(key.Public[:]) != pubHex {
		t.Fatal("generated key mismatch")
	}

	_, tok := f.token(t)
	_, auth, setBundle := startTestAuthority(t, f, tok, key.Public)
	setBundle(f.makeBundle(t, key.Public, bundleBuildOpts{seq: 1, entryByte: 10}), 1)

	inv := &enroll.Invite{
		Version:     enroll.InviteVersion,
		NetworkID:   hex.EncodeToString(f.netID[:]),
		DeviceID:    hex.EncodeToString(f.deviceID),
		BundleToken: tok,
		Authorities: []enroll.Authority{auth},
	}
	uri, err := enroll.EncodeInviteURI(inv)
	if err != nil {
		t.Fatal(err)
	}

	res, err := Enroll(stateDir, uri, false, 15)
	if err != nil {
		t.Fatalf("Enroll(URI): %v", err)
	}
	if res.Status != string(enroll.UpdateUpdated) || res.Seq != 1 || res.CreatedKey {
		t.Fatalf("Enroll result = %+v, want updated seq=1 createdKey=false", res)
	}
	if res.NetworkID != inv.NetworkID || res.DeviceID != inv.DeviceID {
		t.Fatalf("Enroll identity mismatch: got (%s, %s)", res.NetworkID, res.DeviceID)
	}

	st := enroll.NewStore(stateDir)
	active, err := st.LoadActiveVerified()
	if err != nil {
		t.Fatalf("LoadActiveVerified: %v", err)
	}
	if active.Verified.Bundle.Seq != 1 {
		t.Fatalf("active seq = %d, want 1", active.Verified.Bundle.Seq)
	}

	// Re-enroll same device via raw JSON when authority advances to seq 2.
	setBundle(f.makeBundle(t, key.Public, bundleBuildOpts{seq: 2, entryByte: 11}), 2)
	invJSON, err := enroll.EncodeInviteJSON(inv)
	if err != nil {
		t.Fatal(err)
	}
	res2, err := Enroll(stateDir, string(invJSON), false, 0)
	if err != nil {
		t.Fatalf("Enroll(JSON seq 2): %v", err)
	}
	if res2.Seq != 2 || res2.Status != string(enroll.UpdateUpdated) || res2.CreatedKey {
		t.Fatalf("Enroll(seq 2) result = %+v", res2)
	}

	// Enrolling a different identity without force must fail.
	otherInv := *inv
	otherInv.DeviceID = hex.EncodeToString([]byte("other-device"))
	otherURI, err := enroll.EncodeInviteURI(&otherInv)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Enroll(stateDir, otherURI, false, 15); !errors.Is(err, enroll.ErrAlreadyEnrolled) {
		t.Fatalf("different device Enroll err = %v, want ErrAlreadyEnrolled", err)
	}
}

func TestEnrollAutoGeneratesMissingKey(t *testing.T) {
	f := newBundleFixture(t)
	stateDir := filepath.Join(t.TempDir(), "state")

	// Fixture authority seals to a different pubkey; verifying that Enroll
	// creates device.key (0600) before dialing and rejects the mismatched box.
	otherPub, err := enroll.GenerateKey(filepath.Join(t.TempDir(), "other"), false)
	if err != nil {
		t.Fatal(err)
	}
	_, tok := f.token(t)
	_, auth, setBundle := startTestAuthority(t, f, tok, otherPub)
	setBundle(f.makeBundle(t, otherPub, bundleBuildOpts{seq: 1, entryByte: 10}), 1)

	secretPath := "/s3cr3t-base-path-auto"
	auth.URL += secretPath
	inv := &enroll.Invite{
		Version:     enroll.InviteVersion,
		NetworkID:   hex.EncodeToString(f.netID[:]),
		DeviceID:    hex.EncodeToString(f.deviceID),
		BundleToken: tok,
		Authorities: []enroll.Authority{auth},
	}
	uri, err := enroll.EncodeInviteURI(inv)
	if err != nil {
		t.Fatal(err)
	}

	_, err = Enroll(stateDir, uri, false, 10)
	if err == nil {
		t.Fatal("expected error when authority seals challenge to a different device key")
	}
	if _, statErr := os.Stat(enroll.KeyPath(stateDir)); statErr != nil {
		t.Fatalf("expected device.key to be generated: %v", statErr)
	}
	assertNoSecrets(t, err.Error(), uri, tok, auth.URL, secretPath)
}

func TestEnrollRejectsAndRedactsSecrets(t *testing.T) {
	f := newBundleFixture(t)
	stateDir := filepath.Join(t.TempDir(), "state")
	if _, err := GenerateKey(stateDir, false); err != nil {
		t.Fatal(err)
	}
	key, err := enroll.LoadKey(stateDir)
	if err != nil {
		t.Fatal(err)
	}

	if _, err := Enroll("", "{}", false, 10); err == nil {
		t.Fatal("expected error for empty stateDir")
	}
	if _, err := Enroll(stateDir, "{}", false, -1); err == nil {
		t.Fatal("expected error for negative timeout")
	}
	if _, err := Enroll(stateDir, "{}", false, 1<<60); err == nil {
		t.Fatal("expected error for overflowing timeout")
	}

	// Bad invite containing a secret-looking URL and token must return only code.
	badJSON := `{"version":1,"network_id":"` + hex.EncodeToString(f.netID[:]) +
		`","device_id":"` + hex.EncodeToString(f.deviceID) +
		`","bundle_token":"secret-tok-value","authorities":[{"url":"https://192.0.2.55:9443/hidden"}]}`
	if _, err := Enroll(stateDir, badJSON, false, 10); err == nil {
		t.Fatal("expected error for malformed invite")
	} else {
		assertNoSecrets(t, err.Error(), badJSON, "secret-tok-value", "192.0.2.55", "9443", "hidden")
		if !strings.HasPrefix(err.Error(), "enroll: bad_") {
			t.Fatalf("unexpected parse error: %q", err.Error())
		}
	}

	// Wrong bearer token against loopback authority with secret base path.
	_, realTok := f.token(t)
	_, auth, setBundle := startTestAuthority(t, f, realTok, key.Public)
	setBundle(f.makeBundle(t, key.Public, bundleBuildOpts{seq: 1, entryByte: 10}), 1)
	secretPath := "/very-secret-path-42"
	wrongTok := strings.Map(func(r rune) rune {
		if r == 'a' {
			return 'b'
		}
		if r == 'b' {
			return 'a'
		}
		return r
	}, realTok)
	if wrongTok == realTok {
		wrongTok = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	}

	auth.URL += secretPath
	inv := &enroll.Invite{
		Version:     enroll.InviteVersion,
		NetworkID:   hex.EncodeToString(f.netID[:]),
		DeviceID:    hex.EncodeToString(f.deviceID),
		BundleToken: wrongTok,
		Authorities: []enroll.Authority{auth},
	}
	uri, err := enroll.EncodeInviteURI(inv)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Enroll(stateDir, uri, false, 10); err == nil {
		t.Fatal("expected 401 error for wrong bearer token")
	} else {
		assertNoSecrets(t, err.Error(), uri, wrongTok, auth.URL, secretPath)
	}

	// Corrupt signature bundle must be rejected without writing state/bundle.
	badDir := filepath.Join(t.TempDir(), "bad")
	if _, err := GenerateKey(badDir, false); err != nil {
		t.Fatal(err)
	}
	badKey, err := enroll.LoadKey(badDir)
	if err != nil {
		t.Fatal(err)
	}
	_, badAuth, setBad := startTestAuthority(t, f, realTok, badKey.Public)
	setBad(f.makeBundle(t, badKey.Public, bundleBuildOpts{seq: 1, entryByte: 10, corruptSig: true}), 1)
	badAuth.URL += secretPath
	badInv := *inv
	badInv.BundleToken = realTok
	badInv.Authorities = []enroll.Authority{badAuth}
	badURI, err := enroll.EncodeInviteURI(&badInv)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Enroll(badDir, badURI, false, 10); err == nil {
		t.Fatal("expected error for corrupt bundle signature")
	} else {
		assertNoSecrets(t, err.Error(), badURI, realTok, badAuth.URL, secretPath)
	}
	st := enroll.NewStore(badDir)
	if st.HasState() || st.HasActiveBundle() {
		t.Fatal("failed enrollment must not persist state.json or bundle.cbor")
	}

	// Unreachable loopback port must redact host/port/token/path.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	deadAddr := ln.Addr().String()
	_ = ln.Close()
	deadURL := "https://" + deadAddr + secretPath
	deadInv := badInv
	deadInv.Authorities = []enroll.Authority{{URL: deadURL, PinKey: badAuth.PinKey}}
	deadURI, err := enroll.EncodeInviteURI(&deadInv)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Enroll(badDir, deadURI, false, 5); err == nil {
		t.Fatal("expected error for unreachable loopback port")
	} else {
		assertNoSecrets(t, err.Error(), deadURI, realTok, deadURL, deadAddr, secretPath)
	}
}

func TestEnrollThenRunnerStartOverLoopback(t *testing.T) {
	f := newBundleFixture(t)
	stateDir := filepath.Join(t.TempDir(), "state")

	if _, err := GenerateKey(stateDir, false); err != nil {
		t.Fatal(err)
	}
	key, err := enroll.LoadKey(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	_, tok := f.token(t)
	_, auth, setBundle := startTestAuthority(t, f, tok, key.Public)
	setBundle(f.makeBundle(t, key.Public, bundleBuildOpts{seq: 1, entryByte: 10}), 1)

	inv := &enroll.Invite{
		Version:     enroll.InviteVersion,
		NetworkID:   hex.EncodeToString(f.netID[:]),
		DeviceID:    hex.EncodeToString(f.deviceID),
		BundleToken: tok,
		Authorities: []enroll.Authority{auth},
	}
	uri, err := enroll.EncodeInviteURI(inv)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Enroll(stateDir, uri, false, 15); err != nil {
		t.Fatalf("Enroll: %v", err)
	}

	r := NewRunner()
	r.newRuntime = func(engCfg engine.Config, cfg *pathconf.File) (runtimeHandle, statusSource, error) {
		ag := agent.New(agent.Config{}, cfg.Candidates())
		dp := newResolvingDataplane(engCfg.Resolver, engCfg.ProbeTargetFor)
		return &agentTestRuntime{agent: ag, dp: dp}, ag, nil
	}
	if err := r.Start(&Config{TunFD: 12, StateDir: stateDir, DisableAutoUpdate: true}, &fakeProtector{}); err != nil {
		t.Fatalf("Runner.Start after Enroll: %v", err)
	}
	defer func() {
		if err := r.Stop(); err != nil {
			t.Errorf("Runner.Stop: %v", err)
		}
	}()
	if st := r.Status(); !st.Running || st.BundleSeq != 1 {
		t.Fatalf("Status = %+v, want Running=true BundleSeq=1", st)
	}
}

func TestInstallBundleOffline(t *testing.T) {
	f := newBundleFixture(t)
	stateDir := filepath.Join(t.TempDir(), "state")

	if _, err := InstallBundle("", []byte{1}); err == nil {
		t.Fatal("expected error for empty stateDir")
	}
	if _, err := InstallBundle(stateDir, nil); err == nil {
		t.Fatal("expected error for empty bundle")
	}
	if _, err := InstallBundle(stateDir, []byte{0xa0}); err == nil {
		t.Fatal("expected error before enrollment")
	}

	if _, err := GenerateKey(stateDir, false); err != nil {
		t.Fatal(err)
	}
	key, err := enroll.LoadKey(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	_, tok := f.token(t)
	_, auth, setBundle := startTestAuthority(t, f, tok, key.Public)
	b1 := f.makeBundle(t, key.Public, bundleBuildOpts{seq: 1, entryByte: 10})
	b2 := f.makeBundle(t, key.Public, bundleBuildOpts{seq: 2, entryByte: 20})
	b3BadSig := f.makeBundle(t, key.Public, bundleBuildOpts{seq: 3, entryByte: 30, corruptSig: true})
	setBundle(b1, 1)

	inv := &enroll.Invite{
		Version:     enroll.InviteVersion,
		NetworkID:   hex.EncodeToString(f.netID[:]),
		DeviceID:    hex.EncodeToString(f.deviceID),
		BundleToken: tok,
		Authorities: []enroll.Authority{auth},
	}
	uri, err := enroll.EncodeInviteURI(inv)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Enroll(stateDir, uri, false, 15); err != nil {
		t.Fatalf("Enroll: %v", err)
	}

	// Upgrade offline to seq 2.
	seq, err := InstallBundle(stateDir, b2)
	if err != nil {
		t.Fatalf("InstallBundle(seq 2): %v", err)
	}
	if seq != 2 {
		t.Fatalf("seq = %d, want 2", seq)
	}

	// Duplicate seq 2 is accepted as no-op.
	if seq, err := InstallBundle(stateDir, b2); err != nil || seq != 2 {
		t.Fatalf("InstallBundle(dup seq 2) = %d, %v; want 2, nil", seq, err)
	}

	// Older seq 1 (rollback) must be rejected.
	if _, err := InstallBundle(stateDir, b1); err == nil {
		t.Fatal("expected rollback rejection for seq 1")
	}

	// Corrupt signature seq 3 must be rejected.
	if _, err := InstallBundle(stateDir, b3BadSig); err == nil {
		t.Fatal("expected signature rejection for seq 3")
	}

	// Active bundle remains seq 2.
	active, err := enroll.NewStore(stateDir).LoadActiveVerified()
	if err != nil {
		t.Fatalf("LoadActiveVerified: %v", err)
	}
	if active.Verified.Bundle.Seq != 2 {
		t.Fatalf("active seq = %d, want 2", active.Verified.Bundle.Seq)
	}
}

func assertNoSecrets(t *testing.T, msg, rawInvite, token, rawURL string, extra ...string) {
	t.Helper()
	forbidden := []string{rawInvite, token, rawURL}
	if u, err := url.Parse(rawURL); err == nil {
		forbidden = append(forbidden, u.Host, u.Hostname())
	}
	forbidden = append(forbidden, extra...)
	for _, s := range forbidden {
		if s != "" && strings.Contains(msg, s) {
			t.Errorf("error leaked secret %q in %q", s, msg)
		}
	}
}

func TestInstallBundleWithContextCanceled(t *testing.T) {
	f := newBundleFixture(t)
	stateDir := filepath.Join(t.TempDir(), "state")
	if _, err := GenerateKey(stateDir, false); err != nil {
		t.Fatal(err)
	}
	key, err := enroll.LoadKey(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	b1 := f.makeBundle(t, key.Public, bundleBuildOpts{seq: 1, entryByte: 10})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := installBundleWith(ctx, stateDir, b1, enroll.NewManager); err == nil {
		t.Fatal("expected error for canceled context")
	}
}

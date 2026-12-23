package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"meshvpn.local/client/enroll"
	"meshvpn.local/client/localapi"
	spec "meshvpn.local/spec/localapi"
)

type fakeEnrollment struct {
	invites, bundles int
	err              error
	// started and release, when set, hold a call open.
	started, release chan struct{}
}

func (f *fakeEnrollment) wait() {
	if f.started != nil {
		f.started <- struct{}{}
		<-f.release
	}
}

func (f *fakeEnrollment) EnrollNew(context.Context, *enroll.Invite) (*enroll.UpdateResult, error) {
	f.invites++
	f.wait()
	if f.err != nil {
		return nil, f.err
	}
	return &enroll.UpdateResult{Seq: 1}, nil
}

func (f *fakeEnrollment) ImportBytes(context.Context, []byte) (*enroll.InstallResult, error) {
	f.bundles++
	f.wait()
	if f.err != nil {
		return nil, f.err
	}
	return &enroll.InstallResult{Seq: 2}, nil
}

func importController(e enrollment) *sessionController {
	c := testController(true, true)
	c.imports = e
	c.setReady()
	return c
}

func bundleParams(raw []byte) *spec.ImportParams {
	return &spec.ImportParams{Kind: spec.ImportKindBundle, DecodedBundle: raw}
}

func inviteParams(s string) *spec.ImportParams {
	return &spec.ImportParams{Kind: spec.ImportKindInvite, Payload: s}
}

func TestImportIsExclusive(t *testing.T) {
	f := &fakeEnrollment{started: make(chan struct{}), release: make(chan struct{})}
	c := importController(f)
	ctx := context.Background()

	done := make(chan error, 1)
	go func() {
		_, err := c.Import(ctx, bundleParams(nil))
		done <- err
	}()
	<-f.started

	if _, err := c.Import(ctx, bundleParams(nil)); !errors.Is(err, localapi.ErrBusy) {
		t.Errorf("second import: %v", err)
	}
	if _, err := c.Connect(); !errors.Is(err, localapi.ErrBusy) {
		t.Errorf("connect: %v", err)
	}
	if _, _, err := c.Disconnect(); !errors.Is(err, localapi.ErrBusy) {
		t.Errorf("disconnect: %v", err)
	}
	close(f.release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if _, _, err := c.Disconnect(); err != nil {
		t.Errorf("disconnect after import: %v", err)
	}
	if f.bundles != 1 {
		t.Errorf("bundles %d", f.bundles)
	}
}

func TestImportRefusals(t *testing.T) {
	ctx := context.Background()
	f := &fakeEnrollment{}

	starting := testController(true, true)
	starting.imports = f
	if _, err := starting.Import(ctx, bundleParams(nil)); !errors.Is(err, localapi.ErrBusy) {
		t.Errorf("during startup: %v", err)
	}
	disconnected := importController(&fakeEnrollment{})
	disconnected.setDisconnected()
	if _, err := disconnected.Import(ctx, bundleParams(nil)); err != nil {
		t.Fatalf("import while disconnected: %v", err)
	}
	stopping := importController(f)
	stopping.setStopping()
	if _, err := stopping.Import(ctx, bundleParams(nil)); !errors.Is(err, localapi.ErrBusy) {
		t.Errorf("during teardown: %v", err)
	}
	if _, err := importController(nil).Import(ctx, bundleParams(nil)); !errors.Is(err, localapi.ErrUnsupported) {
		t.Errorf("no enrollment backend: %v", err)
	}
	c := importController(f)
	p := inviteParams("{}")
	p.Replace = true
	if _, err := c.Import(ctx, p); err == nil {
		t.Error("replace accepted")
	}
	// A payload naming a file is never opened, even when it holds an invite.
	path := filepath.Join(t.TempDir(), "invite.json")
	valid := `{"version":1,"network_id":"` + hex.EncodeToString(make([]byte, 32)) + `"}`
	if err := os.WriteFile(path, []byte(valid), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Import(ctx, inviteParams(path)); !errors.Is(err, localapi.ErrInvalidInput) {
		t.Errorf("path payload: %v", err)
	}
	if f.invites != 0 || f.bundles != 0 {
		t.Errorf("backend was called: %+v", f)
	}
}

// TestImportEnrollAndBundle runs `import` against the real enroll.Manager and
// a loopback authority.
func TestImportEnrollAndBundle(t *testing.T) {
	ctx := context.Background()
	fx := newCLITestFixture(t)
	dir := t.TempDir()
	mgr, ok := newIPCEnrollment(dir).(*enroll.Manager)
	if !ok {
		t.Fatal("not a manager")
	}
	c := importController(mgr)
	store := enroll.NewStore(dir)

	_, tok := fx.token(t)
	invite := func(auth enroll.Authority) string {
		raw, err := enroll.EncodeInviteJSON(&enroll.Invite{
			Version:     1,
			NetworkID:   hex.EncodeToString(fx.netID[:]),
			DeviceID:    hex.EncodeToString(fx.deviceID),
			BundleToken: tok,
			Authorities: []enroll.Authority{auth},
		})
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}

	// Without a device key nothing is generated or written.
	dead := enroll.Authority{URL: "https://127.0.0.1:1", PinKey: hex.EncodeToString(make([]byte, 32))}
	if _, err := c.Import(ctx, inviteParams(invite(dead))); !errors.Is(err, localapi.ErrUnsupported) {
		t.Fatalf("without key: %v", err)
	}
	pub, err := enroll.GenerateKey(dir, false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Import(ctx, bundleParams(fx.makeBundle(t, pub, 1, 10, false))); !errors.Is(err, localapi.ErrNotEnrolled) {
		t.Fatalf("bundle before enrollment: %v", err)
	}

	_, auth, setBundle := startCLITLSAuthority(t, fx, tok, pub)
	first := fx.makeBundle(t, pub, 2, 10, false)
	setBundle(first, 2)

	// An enrollment made by someone else while the authority is being asked
	// stays as it is.
	other := &enroll.State{NetworkID: hex.EncodeToString(fx.netID[:]), DeviceID: hex.EncodeToString(fx.deviceID)}
	var dialer net.Dialer
	mgr.Client.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		if err := store.SaveState(other); err != nil {
			return nil, err
		}
		return dialer.DialContext(ctx, network, addr)
	}
	if _, err := c.Import(ctx, inviteParams(invite(auth))); !errors.Is(err, localapi.ErrAlreadyEnrolled) {
		t.Fatalf("concurrent enrollment: %v", err)
	}
	if st, err := store.LoadState(); err != nil || st.BundleToken != "" || len(st.Authorities) != 0 || st.Bundle != nil {
		t.Fatalf("concurrent enrollment was changed: %v %v", st, err)
	}
	if store.HasActiveBundle() {
		t.Fatal("bundle written over a concurrent enrollment")
	}
	mgr.Client.DialContext = nil
	if err := os.Remove(store.StatePath()); err != nil {
		t.Fatal(err)
	}

	res, err := c.Import(ctx, inviteParams(invite(auth)))
	if err != nil || res.Result != spec.ImportResultEnrolled || res.BundleSeq != 2 || res.BundleSoftExpiryAt == nil {
		t.Fatalf("enroll: %+v %v", res, err)
	}

	snapshot := func() []byte {
		s, err := os.ReadFile(store.StatePath())
		if err != nil {
			t.Fatal(err)
		}
		b, err := os.ReadFile(store.BundlePath())
		if err != nil {
			t.Fatal(err)
		}
		return append(s, b...)
	}
	before := snapshot()
	// The same identity with other authorities must not be taken either.
	if _, err := c.Import(ctx, inviteParams(invite(dead))); !errors.Is(err, localapi.ErrAlreadyEnrolled) {
		t.Fatalf("second invite: %v", err)
	}
	for name, tc := range map[string]struct {
		raw  []byte
		want error
	}{
		"older":   {fx.makeBundle(t, pub, 1, 11, false), localapi.ErrStaleBundle},
		"forged":  {fx.makeBundle(t, pub, 9, 11, true), localapi.ErrInvalidInput},
		"garbage": {[]byte("not cbor"), localapi.ErrInvalidInput},
		"same":    {first, nil},
	} {
		res, err := c.Import(ctx, bundleParams(tc.raw))
		if !errors.Is(err, tc.want) {
			t.Errorf("%s: %v, want %v", name, err, tc.want)
		}
		if err == nil && res.Result != spec.ImportResultNotModified {
			t.Errorf("%s: %+v", name, res)
		}
	}
	if !bytes.Equal(before, snapshot()) {
		t.Fatal("refused imports changed the state")
	}

	// A held state lock must not outlast the deadline, nor install later.
	newer := fx.makeBundle(t, pub, 3, 12, false)
	unlock, err := store.Lock()
	if err != nil {
		t.Fatal(err)
	}
	short, cancel := context.WithTimeout(ctx, 100*time.Millisecond)
	defer cancel()
	_, err = c.Import(short, bundleParams(newer))
	unlock()
	if !errors.Is(err, localapi.ErrTimeout) || !bytes.Equal(before, snapshot()) {
		t.Fatalf("locked state: %v", err)
	}

	res, err = c.Import(ctx, bundleParams(newer))
	if err != nil || res.Result != spec.ImportResultUpdated || res.BundleSeq != 3 {
		t.Fatalf("update: %+v %v", res, err)
	}
}

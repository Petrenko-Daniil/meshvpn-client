package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"meshvpn.local/client/enroll"
	"meshvpn.local/core/bundle"
	"meshvpn.local/core/chain"
	"meshvpn.local/core/creds"
	"meshvpn.local/core/crypto"
	"meshvpn.local/core/env"
	"meshvpn.local/core/hlc"
	"meshvpn.local/core/pop"
	csync "meshvpn.local/core/sync"
)

type cliTestFixture struct {
	root      crypto.PrivateKey
	issuer    crypto.PrivateKey
	aums      [][]byte
	netID     chain.Hash
	chainHead chain.Hash
	userID    []byte
	deviceID  []byte
	subSecret []byte
}

func newCLITestFixture(t *testing.T) *cliTestFixture {
	t.Helper()
	mk := func(b byte) crypto.PrivateKey {
		k, err := crypto.NewKeyFromSeed(bytes.Repeat([]byte{b}, crypto.SeedSize))
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	root := mk(0x12)
	issuer := mk(0x23)
	aumTime := hlc.New(time.Now().Add(-24*time.Hour).UnixMilli(), 0).Uint64()

	rp := root.Public()
	gen := &chain.AUM{
		Version: 1,
		Kind:    chain.KindGenesis,
		Key:     &chain.KeyDef{Type: chain.KeyTypeEd25519, Public: rp[:], Role: chain.RoleRoot, Weight: 100, Scopes: []string{chain.ScopeChain}, Label: "root"},
		Params:  &chain.Params{NetworkName: "cli-test", ChainThreshold: 100},
		Created: aumTime,
	}
	if err := gen.Sign(root); err != nil {
		t.Fatal(err)
	}
	genRaw, _ := gen.Encode()
	netID, _ := gen.Hash()

	ip := issuer.Public()
	add := &chain.AUM{
		Version: 1,
		Kind:    chain.KindAddKey,
		Prev:    netID[:],
		Key:     &chain.KeyDef{Type: chain.KeyTypeEd25519, Public: ip[:], Role: chain.RoleService, Weight: 0, Scopes: []string{"awg:lease", bundle.ScopeBundleIssue}, Label: "issuer"},
		Created: aumTime + 1,
	}
	if err := add.Sign(root); err != nil {
		t.Fatal(err)
	}
	addRaw, _ := add.Encode()
	head, _ := add.Hash()

	return &cliTestFixture{
		root:      root,
		issuer:    issuer,
		aums:      [][]byte{genRaw, addRaw},
		netID:     netID,
		chainHead: head,
		userID:    bytes.Repeat([]byte{0x42}, 16),
		deviceID:  []byte("cli-device-01"),
		subSecret: bytes.Repeat([]byte{0x53}, 32),
	}
}

func (f *cliTestFixture) token(t *testing.T) ([]byte, string) {
	t.Helper()
	raw, tok, err := csync.BundleToken(f.subSecret, f.userID, f.deviceID)
	if err != nil {
		t.Fatal(err)
	}
	return raw, tok
}

func (f *cliTestFixture) makeBundle(t *testing.T, devPub crypto.BoxPublicKey, seq uint64, entryByte byte, corruptSig bool) []byte {
	t.Helper()
	now := time.Now()
	model := &bundle.Model{
		Nodes: []bundle.ModelNode{
			{
				Ref:     []byte("entry-1"),
				Overlay: []byte{0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1},
				Public: []bundle.ModelEndpoint{
					{
						Ref:     []byte("entry-1/reality"),
						Bucket:  []byte("default"),
						Address: []byte{198, 51, 100, entryByte},
						Port:    443,
						Transport: bundle.Transport{
							Protocol: "vless",
							Params: map[string]bundle.Scalar{
								"security": bundle.Text("reality"),
								"sni":      bundle.Text("www.example.com"),
								"flow":     bundle.Text("xtls-rprx-vision"),
								"pbk":      bundle.Bytes(bytes.Repeat([]byte{0x7a}, 32)),
								"sid":      bundle.Bytes([]byte{0x0a, 0x0b, 0x0c, 0x0d}),
							},
						},
					},
				},
				Caps: 7,
			},
		},
		Tactics: bundle.Tactics{
			SoftExpiryMs: 24 * 3600 * 1000,
			Switching:    bundle.Switching{MaxHops: 3},
		},
		ProbeSink: &bundle.ProbeSink{Address: []byte{127, 0, 0, 1}, Port: 18480},
	}
	view, err := bundle.Project(model, bundle.VariantLogical, f.deviceID, []byte("default"))
	if err != nil {
		t.Fatal(err)
	}
	tokRaw, _ := f.token(t)
	dc := &bundle.DeviceCreds{
		Version:     1,
		DeviceID:    bytes.Clone(f.deviceID),
		Creds:       []bundle.NodeCred{{Target: []byte("entry-1/reality"), Secret: bytes.Repeat([]byte{0x66}, 16)}},
		BundleToken: tokRaw,
	}
	sealedView, err := bundle.SealDeviceView(rand.Reader, devPub, f.netID[:], seq, view)
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := bundle.SealDeviceCreds(rand.Reader, devPub, f.netID[:], seq, dc)
	if err != nil {
		t.Fatal(err)
	}
	b := &bundle.NetworkBundle{
		Version:     1,
		NetworkID:   bytes.Clone(f.netID[:]),
		Audience:    bundle.Audience{Kind: bundle.AudienceDevice, ID: bytes.Clone(f.deviceID)},
		Seq:         seq,
		Created:     hlc.New(now.Add(-time.Minute).UnixMilli(), 0).Uint64(),
		NotAfter:    hlc.New(now.Add(24*time.Hour).UnixMilli(), 0).Uint64(),
		Chain:       f.aums,
		ChainHead:   bytes.Clone(f.chainHead[:]),
		SealedView:  sealedView,
		DeviceCreds: sealed,
	}
	if err := b.Sign(f.issuer); err != nil {
		t.Fatal(err)
	}
	if corruptSig {
		b.Signatures[0].Sig[0] ^= 0xff
	}
	raw, err := b.Encode()
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

type cliRealClock struct{}

func (cliRealClock) Now() int64                        { return time.Now().UnixMilli() }
func (cliRealClock) AfterFunc(int64, func()) env.Timer { return cliNoopTimer{} }

type cliNoopTimer struct{}

func (cliNoopTimer) Stop() bool { return false }

func startCLITLSAuthority(t *testing.T, f *cliTestFixture, tok string, devPub crypto.BoxPublicKey) (*httptest.Server, enroll.Authority, func(raw []byte, seq uint64)) {
	srv, auth, setBundle, _, _ := startCLITLSAuthorityCtrl(t, f, tok, devPub)
	return srv, auth, setBundle
}

func startCLITLSAuthorityCtrl(t *testing.T, f *cliTestFixture, tok string, devPub crypto.BoxPublicKey) (*httptest.Server, enroll.Authority, func(raw []byte, seq uint64), func(bool), func() int) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.IPv4(127, 0, 0, 1)},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, priv)
	if err != nil {
		t.Fatal(err)
	}
	st := csync.NewMemStore()
	for _, a := range f.aums {
		if _, _, err := st.AddAUM(a); err != nil {
			t.Fatal(err)
		}
	}
	nid, err := creds.NodeID(pub)
	if err != nil {
		t.Fatal(err)
	}
	var authID [32]byte
	copy(authID[:], nid)
	auth := csync.NewAuthority(csync.AuthorityConfig{
		NetworkID:   f.netID,
		AuthorityID: authID,
		Store:       st,
	})
	popStore, err := pop.NewStore(pop.StoreConfig{
		Clock: cliRealClock{},
		Rand:  rand.Reader,
	})
	if err != nil {
		t.Fatal(err)
	}

	var mu sync.Mutex
	var curRaw []byte
	var curSeq uint64
	var notModified bool
	var bundleReqs int

	writeErr := func(w http.ResponseWriter, status int, code string) {
		er := &csync.ErrorResponse{Version: 1, Code: code}
		b, _ := er.Encode()
		w.WriteHeader(status)
		_, _ = w.Write(b)
	}

	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/cbor")
		if r.URL.Path == csync.PathHealth {
			code, body := auth.HandleHealthRaw(csync.Caller{Role: csync.CallerAnonymous})
			w.WriteHeader(code)
			_, _ = w.Write(body)
			return
		}
		if r.URL.Path == csync.PathGetBundleChallenge {
			if r.Header.Get("Authorization") != "Bearer "+tok {
				writeErr(w, http.StatusUnauthorized, csync.CodeUnauthorized)
				return
			}
			reqRaw, _ := io.ReadAll(io.LimitReader(r.Body, csync.MaxGetBundleChallengeRequestBytes+1))
			chReq, err := csync.DecodeGetBundleChallengeRequest(reqRaw)
			if err != nil {
				writeErr(w, http.StatusBadRequest, csync.Code(err))
				return
			}
			if !bytes.Equal(chReq.NetworkID, f.netID[:]) {
				writeErr(w, http.StatusBadRequest, csync.CodeWrongNetwork)
				return
			}
			if !bytes.Equal(chReq.DeviceID, f.deviceID) {
				writeErr(w, http.StatusForbidden, csync.CodeForbidden)
				return
			}
			ch, err := popStore.Issue(f.netID[:], f.deviceID, devPub)
			if err != nil {
				writeErr(w, http.StatusInternalServerError, csync.CodeUnavailable)
				return
			}
			resp := &csync.GetBundleChallengeResponse{
				Version:     1,
				ChallengeID: bytes.Clone(ch.ChallengeID[:]),
				Box:         ch.Box,
				ExpiresAt:   ch.ExpiresAt,
			}
			b, _ := resp.Encode()
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(b)
			return
		}
		if r.URL.Path != csync.PathGetBundle {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if r.Header.Get("Authorization") != "Bearer "+tok {
			writeErr(w, http.StatusUnauthorized, csync.CodeUnauthorized)
			return
		}
		reqRaw, _ := io.ReadAll(io.LimitReader(r.Body, csync.MaxGetBundleRequestBytes+1))
		req, err := csync.DecodeGetBundleRequest(reqRaw)
		if err != nil {
			writeErr(w, http.StatusBadRequest, csync.Code(err))
			return
		}
		if req.Pop == nil {
			writeErr(w, http.StatusUnauthorized, csync.CodePopRequired)
			return
		}
		if err := popStore.Verify(req.Pop.ChallengeID, req.Pop.Proof, pop.RequestBinding{
			NetworkID:       req.NetworkID,
			AudienceKind:    req.Audience.Kind,
			AudienceID:      req.Audience.ID,
			KnownSeq:        req.KnownSeq,
			KnownBundleHash: req.KnownBundleHash,
			KnownChainHead:  req.KnownChainHead,
			KnownOpsDigest:  req.KnownOpsDigest,
			KnownOpCount:    req.KnownOpCount,
		}); err != nil {
			writeErr(w, http.StatusUnauthorized, csync.CodePopInvalid)
			return
		}
		mu.Lock()
		bundleReqs++
		raw := bytes.Clone(curRaw)
		seq := curSeq
		nm := notModified
		mu.Unlock()
		resp := &csync.GetBundleResponse{
			Version:   1,
			Status:    csync.BundleOK,
			ChainHead: bytes.Clone(f.chainHead[:]),
			OpsDigest: bytes.Repeat([]byte{byte(seq % 251)}, 32),
			Bundle:    raw,
			Seq:       seq,
		}
		if nm {
			resp.Status = csync.BundleNotModified
			resp.Bundle = nil
			resp.Seq = 0
		}
		b, _ := resp.Encode()
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(b)
	}))
	srv.TLS = &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: priv}},
	}
	srv.StartTLS()
	t.Cleanup(srv.Close)

	setBundle := func(raw []byte, seq uint64) {
		mu.Lock()
		defer mu.Unlock()
		curRaw = bytes.Clone(raw)
		curSeq = seq
		notModified = false
	}
	setNotModified := func(v bool) {
		mu.Lock()
		defer mu.Unlock()
		notModified = v
	}
	reqCount := func() int {
		mu.Lock()
		defer mu.Unlock()
		return bundleReqs
	}
	return srv, enroll.Authority{URL: srv.URL, PinKey: hex.EncodeToString(pub)}, setBundle, setNotModified, reqCount
}

func TestCLIEndToEndKeygenEnrollUpdateAndUpBundle(t *testing.T) {
	f := newCLITestFixture(t)
	stateDir := filepath.Join(t.TempDir(), "state")

	// 1. meshvpn keygen: prints only public key, never private key.
	var out, errBuf bytes.Buffer
	if code := dispatch([]string{"keygen", "--state-dir", stateDir}, &out, &errBuf); code != 0 {
		t.Fatalf("keygen exit=%d stderr=%s", code, errBuf.String())
	}
	key, err := enroll.LoadKey(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	pubHex := hex.EncodeToString(key.Public[:])
	privHex := hex.EncodeToString(key.Private[:])
	if !strings.Contains(out.String(), pubHex) {
		t.Fatalf("keygen stdout %q missing public key", out.String())
	}
	if strings.Contains(out.String(), privHex) || strings.Contains(errBuf.String(), privHex) {
		t.Fatal("keygen leaked private key")
	}

	// 2. meshvpn enroll <invite>: stores pins + fetches bundle seq=1, never prints token.
	_, tok := f.token(t)
	_, authCfg, setBundle := startCLITLSAuthority(t, f, tok, key.Public)
	b1 := f.makeBundle(t, key.Public, 1, 10, false)
	setBundle(b1, 1)

	inv := &enroll.Invite{
		Version:     enroll.InviteVersion,
		NetworkID:   hex.EncodeToString(f.netID[:]),
		DeviceID:    hex.EncodeToString(f.deviceID),
		BundleToken: tok,
		Authorities: []enroll.Authority{authCfg},
	}
	invPath := filepath.Join(t.TempDir(), "invite.json")
	invBytes, _ := json.Marshal(inv)
	if err := os.WriteFile(invPath, invBytes, 0o600); err != nil {
		t.Fatal(err)
	}

	out.Reset()
	errBuf.Reset()
	if code := dispatch([]string{"enroll", invPath, "--state-dir", stateDir}, &out, &errBuf); code != 0 {
		t.Fatalf("enroll exit=%d stderr=%s", code, errBuf.String())
	}
	if strings.Contains(out.String(), tok) || strings.Contains(errBuf.String(), tok) {
		t.Fatal("enroll leaked bundle_token")
	}
	if !strings.Contains(out.String(), "seq=1") {
		t.Fatalf("enroll output = %q, want seq=1", out.String())
	}

	// 3. meshvpn bundle update: fetches seq=2.
	b2 := f.makeBundle(t, key.Public, 2, 11, false)
	setBundle(b2, 2)
	out.Reset()
	errBuf.Reset()
	if code := dispatch([]string{"bundle", "update", "--state-dir", stateDir}, &out, &errBuf); code != 0 {
		t.Fatalf("bundle update exit=%d stderr=%s", code, errBuf.String())
	}
	if strings.Contains(out.String(), tok) || strings.Contains(out.String(), privHex) {
		t.Fatal("bundle update leaked secrets")
	}
	if !strings.Contains(out.String(), "seq=2") {
		t.Fatalf("bundle update output = %q, want seq=2", out.String())
	}

	// 4. meshvpn bundle update rejects bad/older bundle and keeps seq=2 active.
	setBundle(f.makeBundle(t, key.Public, 3, 12, true), 3)
	out.Reset()
	errBuf.Reset()
	if code := dispatch([]string{"bundle", "update", "--state-dir", stateDir}, &out, &errBuf); code == 0 {
		t.Fatal("bundle update accepted bad signature")
	}

	// 5. meshvpn up --bundle <file>: verifies before touching host network.
	b3 := f.makeBundle(t, key.Public, 3, 13, false)
	b3File := filepath.Join(t.TempDir(), "b3.cbor")
	if err := os.WriteFile(b3File, b3, 0o600); err != nil {
		t.Fatal(err)
	}
	bOldFile := filepath.Join(t.TempDir(), "old.cbor")
	if err := os.WriteFile(bOldFile, b1, 0o600); err != nil {
		t.Fatal(err)
	}
	bBadFile := filepath.Join(t.TempDir(), "bad.cbor")
	if err := os.WriteFile(bBadFile, f.makeBundle(t, key.Public, 4, 14, true), 0o600); err != nil {
		t.Fatal(err)
	}

	// Valid bundle file compiles cleanly to pathconf.File and updates active seq=3.
	cfg, err := loadUpConfig(upConfigOptions{BundleFile: b3File, StateDir: stateDir}, nil)
	if err != nil {
		t.Fatalf("loadUpConfig(--bundle valid): %v", err)
	}
	eps, err := cfg.Endpoints()
	if err != nil || len(eps) != 1 || eps[0].Addr.String() != "198.51.100.13" {
		t.Fatalf("unexpected endpoints from bundle: %v %v", eps, err)
	}

	// Older and tampered bundles fail in `meshvpn up --bundle` before touching OS network.
	for _, badPath := range []string{bOldFile, bBadFile} {
		out.Reset()
		errBuf.Reset()
		if code := dispatch([]string{"up", "--bundle", badPath, "--state-dir", stateDir}, &out, &errBuf); code == 0 {
			t.Fatalf("up --bundle %s succeeded, want failure", badPath)
		}
	}

	// Mutually exclusive --bundle and --paths rejected.
	out.Reset()
	errBuf.Reset()
	if code := dispatch([]string{"up", "--bundle", b3File, "--paths", "p.json", "--state-dir", stateDir}, &out, &errBuf); code == 0 {
		t.Fatal("up accepted both --bundle and --paths")
	}

	// Offline fallback: loadUpConfig with no --bundle and no explicit --paths uses active seq=3.
	offlineCfg, err := loadUpConfig(upConfigOptions{StateDir: stateDir}, nil)
	if err != nil {
		t.Fatalf("loadUpConfig offline: %v", err)
	}
	offEps, err := offlineCfg.Endpoints()
	if err != nil || len(offEps) != 1 || offEps[0].Addr.String() != "198.51.100.13" {
		t.Fatalf("unexpected offline endpoints: %v %v", offEps, err)
	}
}

func TestCLIEnrollStdinAndRedaction(t *testing.T) {
	f := newCLITestFixture(t)
	stateDir := filepath.Join(t.TempDir(), "state")

	var out, errBuf bytes.Buffer
	if code := dispatch([]string{"keygen", "--state-dir", stateDir, "--json"}, &out, &errBuf); code != 0 {
		t.Fatalf("keygen exit=%d stderr=%s", code, errBuf.String())
	}
	key, err := enroll.LoadKey(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	privHex := hex.EncodeToString(key.Private[:])

	_, tok := f.token(t)
	_, authCfg, setBundle := startCLITLSAuthority(t, f, tok, key.Public)
	setBundle(f.makeBundle(t, key.Public, 1, 21, false), 1)

	inv := &enroll.Invite{
		Version:     enroll.InviteVersion,
		NetworkID:   hex.EncodeToString(f.netID[:]),
		DeviceID:    hex.EncodeToString(f.deviceID),
		BundleToken: tok,
		Authorities: []enroll.Authority{authCfg},
	}
	invURI, err := enroll.EncodeInviteURI(inv)
	if err != nil {
		t.Fatal(err)
	}
	invJSON, err := enroll.EncodeInviteJSON(inv)
	if err != nil {
		t.Fatal(err)
	}

	// 1. --stdin accepts a meshvpn-invite:... URI and outputs JSON without secrets.
	out.Reset()
	errBuf.Reset()
	if code := dispatchIO([]string{"enroll", "--stdin", "--json", "--state-dir", stateDir}, strings.NewReader(invURI+"\n"), &out, &errBuf); code != 0 {
		t.Fatalf("enroll --stdin exit=%d stderr=%s", code, errBuf.String())
	}
	for _, secret := range []string{tok, invURI, privHex} {
		if strings.Contains(out.String(), secret) || strings.Contains(errBuf.String(), secret) {
			t.Fatalf("enroll --stdin leaked secret material")
		}
	}
	var summary struct {
		Status    string `json:"status"`
		NetworkID string `json:"network_id"`
		DeviceID  string `json:"device_id"`
		Seq       uint64 `json:"seq"`
		Authority string `json:"authority"`
	}
	if err := json.Unmarshal(out.Bytes(), &summary); err != nil {
		t.Fatalf("decode enroll JSON %q: %v", out.String(), err)
	}
	if summary.Status != string(enroll.UpdateUpdated) || summary.Seq != 1 || summary.Authority != authCfg.URL {
		t.Fatalf("unexpected enroll summary: %+v", summary)
	}

	// 2. Positional "-" accepts raw JSON invite on stdin (with --force).
	out.Reset()
	errBuf.Reset()
	if code := dispatchIO([]string{"enroll", "-", "--force", "--json", "--state-dir", stateDir}, bytes.NewReader(invJSON), &out, &errBuf); code != 0 {
		t.Fatalf("enroll - exit=%d stderr=%s", code, errBuf.String())
	}
	for _, secret := range []string{tok, string(invJSON), privHex} {
		if strings.Contains(out.String(), secret) || strings.Contains(errBuf.String(), secret) {
			t.Fatalf("enroll - leaked secret material")
		}
	}

	// 3. Rejects positional args when --stdin is set.
	out.Reset()
	errBuf.Reset()
	if code := dispatchIO([]string{"enroll", "--stdin", "extra", "--state-dir", stateDir}, strings.NewReader(invURI), &out, &errBuf); code == 0 {
		t.Fatal("enroll --stdin with positional arg succeeded")
	}

	// 4. Rejects nil stdin, empty stdin, invalid URI, and oversized stdin without echoing input.
	secretMarker := "super-secret-invite-marker-xyz"
	cases := []struct {
		name  string
		stdin io.Reader
		args  []string
	}{
		{"nil-stdin", nil, []string{"enroll", "--stdin", "--state-dir", stateDir}},
		{"empty-stdin", strings.NewReader("   \n"), []string{"enroll", "--stdin", "--state-dir", stateDir}},
		{"bad-uri", strings.NewReader(enroll.InviteURIPrefix + secretMarker), []string{"enroll", "--stdin", "--state-dir", stateDir}},
		{"bad-url-secret", strings.NewReader(`{"version":1,"network_id":"` + inv.NetworkID + `","device_id":"` + inv.DeviceID + `","bundle_token":"` + tok + `","authorities":[{"url":"http://` + secretMarker + `","webpki":true}]}`), []string{"enroll", "--stdin", "--state-dir", stateDir}},
		{"oversized", strings.NewReader(strings.Repeat("a", maxInviteInputBytes+1)), []string{"enroll", "--stdin", "--state-dir", stateDir}},
	}
	for _, tc := range cases {
		out.Reset()
		errBuf.Reset()
		if code := dispatchIO(tc.args, tc.stdin, &out, &errBuf); code == 0 {
			t.Fatalf("%s unexpectedly succeeded", tc.name)
		}
		for _, secret := range []string{secretMarker, tok, invURI, privHex} {
			if strings.Contains(out.String(), secret) || strings.Contains(errBuf.String(), secret) {
				t.Fatalf("%s leaked secret in output/stderr: out=%q err=%q", tc.name, out.String(), errBuf.String())
			}
		}
	}

	// 5. Rejects bad token from authority without leaking token.
	badInv := *inv
	badInv.BundleToken = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	badURI, err := enroll.EncodeInviteURI(&badInv)
	if err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errBuf.Reset()
	if code := dispatchIO([]string{"enroll", "--stdin", "--force", "--state-dir", stateDir}, strings.NewReader(badURI), &out, &errBuf); code == 0 {
		t.Fatal("enroll with bad token succeeded")
	}
	if strings.Contains(out.String(), badInv.BundleToken) || strings.Contains(errBuf.String(), badInv.BundleToken) {
		t.Fatal("enroll error leaked bad bundle_token")
	}
}

func TestCLIReEnrollReplacesAuthoritiesAndKeepsRollback(t *testing.T) {
	f := newCLITestFixture(t)
	stateDir := filepath.Join(t.TempDir(), "state")

	var out, errBuf bytes.Buffer
	if code := dispatch([]string{"keygen", "--state-dir", stateDir}, &out, &errBuf); code != 0 {
		t.Fatalf("keygen exit=%d stderr=%s", code, errBuf.String())
	}
	key, err := enroll.LoadKey(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	_, tok := f.token(t)

	srvA, authA, setA, _, reqsA := startCLITLSAuthorityCtrl(t, f, tok, key.Public)
	srvB, authB, setB, setNotModB, _ := startCLITLSAuthorityCtrl(t, f, tok, key.Public)
	srvC, authC, setC, _, _ := startCLITLSAuthorityCtrl(t, f, tok, key.Public)
	_, authD, setD, _, _ := startCLITLSAuthorityCtrl(t, f, tok, key.Public)
	_, authE, setE, _, _ := startCLITLSAuthorityCtrl(t, f, tok, key.Public)

	writeInvite := func(name string, auths ...enroll.Authority) string {
		t.Helper()
		inv := &enroll.Invite{
			Version:     enroll.InviteVersion,
			NetworkID:   hex.EncodeToString(f.netID[:]),
			DeviceID:    hex.EncodeToString(f.deviceID),
			BundleToken: tok,
			Authorities: auths,
		}
		raw, err := json.Marshal(inv)
		if err != nil {
			t.Fatal(err)
		}
		p := filepath.Join(t.TempDir(), name+".json")
		if err := os.WriteFile(p, raw, 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	assertAuthorities := func(want ...enroll.Authority) *enroll.State {
		t.Helper()
		st, err := enroll.NewStore(stateDir).LoadState()
		if err != nil {
			t.Fatalf("LoadState: %v", err)
		}
		if len(st.Authorities) != len(want) {
			t.Fatalf("authorities len = %d (%+v), want %d (%+v)", len(st.Authorities), st.Authorities, len(want), want)
		}
		for i := range want {
			if st.Authorities[i] != want[i] {
				t.Fatalf("authorities[%d] = %+v, want %+v", i, st.Authorities[i], want[i])
			}
		}
		return st
	}

	b1 := f.makeBundle(t, key.Public, 1, 10, false)
	b2 := f.makeBundle(t, key.Public, 2, 11, false)
	b2Alt := f.makeBundle(t, key.Public, 2, 99, false)
	b3 := f.makeBundle(t, key.Public, 3, 12, false)
	b4 := f.makeBundle(t, key.Public, 4, 13, false)

	// 1. Initial CLI enroll on authority A (seq=1), then update to seq=2.
	setA(b1, 1)
	invA := writeInvite("inv-a", authA)
	out.Reset()
	errBuf.Reset()
	if code := dispatch([]string{"enroll", invA, "--state-dir", stateDir}, &out, &errBuf); code != 0 {
		t.Fatalf("initial enroll exit=%d stderr=%s", code, errBuf.String())
	}
	setA(b2, 2)
	out.Reset()
	errBuf.Reset()
	if code := dispatch([]string{"bundle", "update", "--state-dir", stateDir}, &out, &errBuf); code != 0 {
		t.Fatalf("bundle update to seq=2 exit=%d stderr=%s", code, errBuf.String())
	}
	st2 := assertAuthorities(authA)
	if st2.Bundle == nil || st2.Bundle.Seq != 2 {
		t.Fatalf("expected bundle seq=2 after update, got %+v", st2.Bundle)
	}
	b2Hash := st2.Bundle.BundleHash

	// 2. Re-enrolling without --force rejects older seq and same-seq substitution,
	// leaving the previous authority list and active bundle untouched.
	invBC := writeInvite("inv-bc", authB, authC)
	setB(b1, 1)
	setC(b2Alt, 2)
	out.Reset()
	errBuf.Reset()
	if code := dispatch([]string{"enroll", invBC, "--state-dir", stateDir}, &out, &errBuf); code == 0 {
		t.Fatalf("re-enroll accepted rollback/substitution: stdout=%s", out.String())
	}
	stAfterReject := assertAuthorities(authA)
	if stAfterReject.Bundle == nil || stAfterReject.Bundle.Seq != 2 || stAfterReject.Bundle.BundleHash != b2Hash {
		t.Fatalf("rejected re-enroll altered bundle state: %+v", stAfterReject.Bundle)
	}

	// 3. Re-enrolling with BundleNotModified replaces [A] with [B, C] and keeps seq=2.
	setNotModB(true)
	aReqsBefore := reqsA()
	out.Reset()
	errBuf.Reset()
	if code := dispatch([]string{"enroll", invBC, "--state-dir", stateDir}, &out, &errBuf); code != 0 {
		t.Fatalf("re-enroll (not_modified) exit=%d stderr=%s", code, errBuf.String())
	}
	if strings.Contains(out.String(), tok) || strings.Contains(errBuf.String(), tok) {
		t.Fatal("re-enroll leaked bundle_token")
	}
	if !strings.Contains(out.String(), "status=not_modified") || !strings.Contains(out.String(), "seq=2") || !strings.Contains(out.String(), authB.URL) {
		t.Fatalf("unexpected re-enroll output: %q", out.String())
	}
	stBC := assertAuthorities(authB, authC)
	if stBC.Bundle == nil || stBC.Bundle.Seq != 2 || stBC.Bundle.BundleHash != b2Hash {
		t.Fatalf("re-enroll (not_modified) lost rollback state: %+v", stBC.Bundle)
	}

	// Old authority A is gone; bundle update must still reject rollback on [B, C]
	// and accept seq=3 without contacting A.
	srvA.Close()
	setB(b1, 1)
	setC(b2Alt, 2)
	out.Reset()
	errBuf.Reset()
	if code := dispatch([]string{"bundle", "update", "--state-dir", stateDir}, &out, &errBuf); code == 0 {
		t.Fatalf("bundle update after re-enroll accepted rollback: stdout=%s", out.String())
	}
	setB(b3, 3)
	out.Reset()
	errBuf.Reset()
	if code := dispatch([]string{"bundle", "update", "--state-dir", stateDir}, &out, &errBuf); code != 0 {
		t.Fatalf("bundle update to seq=3 exit=%d stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "seq=3") || !strings.Contains(out.String(), authB.URL) {
		t.Fatalf("unexpected bundle update output: %q", out.String())
	}
	if got := reqsA(); got != aReqsBefore {
		t.Fatalf("old authority A received %d requests after re-enroll", got-aReqsBefore)
	}

	// 4. Re-enrolling onto a newer bundle (BundleOK seq=4) replaces [B, C] with [D]
	// and keeps rollback protection at seq=4.
	setD(b4, 4)
	invD := writeInvite("inv-d", authD)
	out.Reset()
	errBuf.Reset()
	if code := dispatch([]string{"enroll", invD, "--state-dir", stateDir}, &out, &errBuf); code != 0 {
		t.Fatalf("re-enroll (updated seq=4) exit=%d stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "status=updated") || !strings.Contains(out.String(), "seq=4") || !strings.Contains(out.String(), authD.URL) {
		t.Fatalf("unexpected re-enroll seq=4 output: %q", out.String())
	}
	stD := assertAuthorities(authD)
	if stD.Bundle == nil || stD.Bundle.Seq != 4 {
		t.Fatalf("expected bundle seq=4 after re-enroll, got %+v", stD.Bundle)
	}
	b4Hash := stD.Bundle.BundleHash
	srvB.Close()
	srvC.Close()
	setD(b3, 3)
	out.Reset()
	errBuf.Reset()
	if code := dispatch([]string{"bundle", "update", "--state-dir", stateDir}, &out, &errBuf); code == 0 {
		t.Fatalf("bundle update after seq=4 re-enroll accepted seq=3: stdout=%s", out.String())
	}

	// 5. Re-enrolling when the new authority returns the exact same bundle (BundleOK
	// duplicate) replaces [D] with [E] while keeping seq=4 and its hash.
	setE(b4, 4)
	invE := writeInvite("inv-e", authE)
	out.Reset()
	errBuf.Reset()
	if code := dispatch([]string{"enroll", invE, "--state-dir", stateDir}, &out, &errBuf); code != 0 {
		t.Fatalf("re-enroll (duplicate BundleOK) exit=%d stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "status=not_modified") || !strings.Contains(out.String(), "seq=4") || !strings.Contains(out.String(), authE.URL) {
		t.Fatalf("unexpected duplicate re-enroll output: %q", out.String())
	}
	stE := assertAuthorities(authE)
	if stE.Bundle == nil || stE.Bundle.Seq != 4 || stE.Bundle.BundleHash != b4Hash {
		t.Fatalf("duplicate re-enroll lost rollback state: %+v", stE.Bundle)
	}
}

func TestCLIHelpEnglish(t *testing.T) {
	var out, errBuf bytes.Buffer
	if code := dispatch([]string{"--help"}, &out, &errBuf); code != 0 {
		t.Fatalf("--help exit=%d", code)
	}
	for _, want := range []string{"meshvpn keygen", "meshvpn enroll", "--stdin", "meshvpn bundle update", "--bundle FILE"} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("help output missing %q:\n%s", want, out.String())
		}
	}
	out.Reset()
	if code := dispatch([]string{"bundle", "--help"}, &out, &errBuf); code != 0 {
		t.Fatalf("bundle --help exit=%d", code)
	}
	if !strings.Contains(out.String(), "meshvpn bundle update") {
		t.Fatalf("bundle help missing update: %s", out.String())
	}
	errBuf.Reset()
	_ = dispatch([]string{"enroll", "--help"}, &out, &errBuf)
	if !strings.Contains(errBuf.String(), "-stdin") {
		t.Fatalf("enroll --help stderr missing -stdin: %s", errBuf.String())
	}
}

package enroll

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"meshvpn.local/core/bundle"
	"meshvpn.local/core/chain"
	"meshvpn.local/core/creds"
	"meshvpn.local/core/crypto"
	"meshvpn.local/core/env"
	"meshvpn.local/core/hlc"
	"meshvpn.local/core/pop"
	csync "meshvpn.local/core/sync"
)

// testWorld builds deterministic test keys, a valid trust chain with an issuer
// key (scope "bundle:issue") and an unauthorized key, and helper builders for
// device NetworkBundles.
type testWorld struct {
	root        crypto.PrivateKey
	issuer      crypto.PrivateKey
	noScope     crypto.PrivateKey
	aums        [][]byte
	netID       chain.Hash
	chainHead   chain.Hash
	userID      []byte
	deviceID    []byte
	subSecretG0 []byte
	subSecretG1 []byte
	baseTime    time.Time
}

func newTestWorld(t testing.TB) *testWorld {
	t.Helper()
	makeKey := func(b byte) crypto.PrivateKey {
		k, err := crypto.NewKeyFromSeed(bytes.Repeat([]byte{b}, crypto.SeedSize))
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	root := makeKey(0x11)
	issuer := makeKey(0x22)
	noScope := makeKey(0x33)

	baseTime := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	aumTime := hlc.New(baseTime.Add(-24*time.Hour).UnixMilli(), 0).Uint64()

	keyDef := func(k crypto.PrivateKey, role uint8, weight uint16, label string, scopes ...string) *chain.KeyDef {
		pub := k.Public()
		if scopes == nil {
			scopes = []string{}
		}
		return &chain.KeyDef{
			Type:   chain.KeyTypeEd25519,
			Public: pub[:],
			Role:   role,
			Weight: weight,
			Scopes: scopes,
			Label:  label,
		}
	}

	gen := &chain.AUM{
		Version: 1,
		Kind:    chain.KindGenesis,
		Key:     keyDef(root, chain.RoleRoot, 100, "root", chain.ScopeChain),
		Params:  &chain.Params{NetworkName: "test-net", ChainThreshold: 100},
		Created: aumTime,
	}
	if err := gen.Sign(root); err != nil {
		t.Fatal(err)
	}
	genRaw, err := gen.Encode()
	if err != nil {
		t.Fatal(err)
	}
	netID, err := gen.Hash()
	if err != nil {
		t.Fatal(err)
	}

	addIssuer := &chain.AUM{
		Version: 1,
		Kind:    chain.KindAddKey,
		Prev:    netID[:],
		Key:     keyDef(issuer, chain.RoleService, 0, "authority-issuer", "awg:lease", bundle.ScopeBundleIssue),
		Created: aumTime + 1,
	}
	if err := addIssuer.Sign(root); err != nil {
		t.Fatal(err)
	}
	addIssuerRaw, err := addIssuer.Encode()
	if err != nil {
		t.Fatal(err)
	}
	h1, err := addIssuer.Hash()
	if err != nil {
		t.Fatal(err)
	}

	addNoScope := &chain.AUM{
		Version: 1,
		Kind:    chain.KindAddKey,
		Prev:    h1[:],
		Key:     keyDef(noScope, chain.RoleAdmin, 10, "no-bundle-scope", "nodes:write"),
		Created: aumTime + 2,
	}
	if err := addNoScope.Sign(root); err != nil {
		t.Fatal(err)
	}
	addNoScopeRaw, err := addNoScope.Encode()
	if err != nil {
		t.Fatal(err)
	}
	h2, err := addNoScope.Hash()
	if err != nil {
		t.Fatal(err)
	}

	return &testWorld{
		root:        root,
		issuer:      issuer,
		noScope:     noScope,
		aums:        [][]byte{genRaw, addIssuerRaw, addNoScopeRaw},
		netID:       netID,
		chainHead:   h2,
		userID:      bytes.Repeat([]byte{0x41}, 16),
		deviceID:    []byte("device-test-01"),
		subSecretG0: bytes.Repeat([]byte{0x51}, 32),
		subSecretG1: bytes.Repeat([]byte{0x52}, 32),
		baseTime:    baseTime,
	}
}

func (w *testWorld) bundleToken(t testing.TB, gen int) ([]byte, string) {
	t.Helper()
	sec := w.subSecretG0
	if gen == 1 {
		sec = w.subSecretG1
	}
	raw, tok, err := csync.BundleToken(sec, w.userID, w.deviceID)
	if err != nil {
		t.Fatal(err)
	}
	return raw, tok
}

type bundleOpts struct {
	seq         uint64
	created     time.Time
	notAfter    time.Time
	devicePub   crypto.BoxPublicKey
	tokenGen    int
	signer      *crypto.PrivateKey
	corruptSig  bool
	aums        [][]byte
	chainHead   []byte
	networkID   []byte
	entryIPByte byte
}

func (w *testWorld) makeBundle(t testing.TB, opts bundleOpts) []byte {
	t.Helper()
	if opts.seq == 0 {
		opts.seq = 1
	}
	if opts.created.IsZero() {
		opts.created = w.baseTime
	}
	if opts.notAfter.IsZero() {
		opts.notAfter = opts.created.Add(24 * time.Hour)
	}
	if opts.entryIPByte == 0 {
		opts.entryIPByte = 4
	}
	netID := opts.networkID
	if len(netID) == 0 {
		netID = w.netID[:]
	}
	aums := opts.aums
	if len(aums) == 0 {
		aums = w.aums
	}
	head := opts.chainHead
	if len(head) == 0 {
		head = w.chainHead[:]
	}
	signer := w.issuer
	if opts.signer != nil {
		signer = *opts.signer
	}

	model := &bundle.Model{
		Nodes: []bundle.ModelNode{
			{
				Ref:     []byte("entry-1"),
				Overlay: []byte{0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1},
				Public: []bundle.ModelEndpoint{
					{
						Ref:     []byte("entry-1/reality"),
						Bucket:  []byte("default"),
						Address: []byte{198, 51, 100, opts.entryIPByte},
						Port:    443,
						Transport: bundle.Transport{
							Protocol: "vless",
							Params: map[string]bundle.Scalar{
								"security": bundle.Text("reality"),
								"sni":      bundle.Text("www.example.com"),
								"flow":     bundle.Text("xtls-rprx-vision"),
								"pbk":      bundle.Bytes(bytes.Repeat([]byte{0x77}, 32)),
								"sid":      bundle.Bytes([]byte{0x01, 0x02, 0x03, 0x04}),
							},
						},
					},
				},
				Region: "EU",
				Caps:   7,
			},
		},
		Tactics: bundle.Tactics{
			SoftExpiryMs: 12 * 3600 * 1000,
			Probe: bundle.ProbeBudget{
				HandshakesPerHour: 60,
				BytesPerHour:      8 << 20,
				ParallelTLSPerSNI: 2,
				StaggerMs:         250,
				NewTLSIntervalMs:  600000,
			},
			Switching: bundle.Switching{
				UpgradeGainPPM: 150000,
				UpgradeHoldMs:  300000,
				MinPathLifeMs:  600000,
				FreezeMs:       4000,
				MaxHops:        3,
			},
		},
		ProbeSink: &bundle.ProbeSink{
			Address: []byte{127, 0, 0, 1},
			Port:    18480,
		},
	}

	view, err := bundle.Project(model, bundle.VariantLogical, w.deviceID, []byte("default"))
	if err != nil {
		t.Fatal(err)
	}
	tokRaw, _ := w.bundleToken(t, opts.tokenGen)
	dc := &bundle.DeviceCreds{
		Version:  1,
		DeviceID: bytes.Clone(w.deviceID),
		Creds: []bundle.NodeCred{
			{
				Target: []byte("entry-1/reality"),
				Secret: bytes.Repeat([]byte{0x61}, 16),
			},
		},
		BundleToken: tokRaw,
	}
	sealedView, err := bundle.SealDeviceView(rand.Reader, opts.devicePub, netID, opts.seq, view)
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := bundle.SealDeviceCreds(rand.Reader, opts.devicePub, netID, opts.seq, dc)
	if err != nil {
		t.Fatal(err)
	}
	b := &bundle.NetworkBundle{
		Version:     1,
		NetworkID:   bytes.Clone(netID),
		Audience:    bundle.Audience{Kind: bundle.AudienceDevice, ID: bytes.Clone(w.deviceID)},
		Seq:         opts.seq,
		Created:     hlc.New(opts.created.UnixMilli(), 0).Uint64(),
		NotAfter:    hlc.New(opts.notAfter.UnixMilli(), 0).Uint64(),
		Chain:       aums,
		ChainHead:   bytes.Clone(head),
		SealedView:  sealedView,
		DeviceCreds: sealed,
	}
	if err := b.Sign(signer); err != nil {
		t.Fatal(err)
	}
	if opts.corruptSig {
		b.Signatures[0].Sig[0] ^= 0xff
	}
	raw, err := b.Encode()
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// testAuthorityStub wraps core/sync.Authority behind an httptest TLS 1.3
// Ed25519 server and adds POST /v1/bundle for device bundle tests.
type testAuthorityStub struct {
	t        testing.TB
	world    *testWorld
	auth     *csync.Authority
	srv      *httptest.Server
	pubKey   ed25519.PublicKey
	nodeID   []byte
	popClock *stubClock
	popStore *pop.Store

	mu             sync.Mutex
	mode           string // "ok", "not_modified", "stale", "http_500", "http_401", "expire_once"
	devicePub      crypto.BoxPublicKey
	bundleRaw      []byte
	bundleSeq      uint64
	opsDigest      [32]byte
	acceptedToks   []string
	challengeCount int
	reqCount       int
	lastReq        *csync.GetBundleRequest
	lastAuthToken  string
}

type stubClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *stubClock) Now() int64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now.UnixMilli()
}

func (c *stubClock) AfterFunc(int64, func()) env.Timer { return noopTimer{} }

func (c *stubClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(d)
	c.mu.Unlock()
}

type noopTimer struct{}

func (noopTimer) Stop() bool { return true }

func newEd25519TLS(t testing.TB) (tls.Certificate, ed25519.PublicKey) {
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
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}, pub
}

func newTestAuthorityStub(t testing.TB, w *testWorld, tok string, devPub crypto.BoxPublicKey) *testAuthorityStub {
	t.Helper()
	st := csync.NewMemStore()
	for _, a := range w.aums {
		if _, _, err := st.AddAUM(a); err != nil {
			t.Fatal(err)
		}
	}
	cert, pub := newEd25519TLS(t)
	nid, err := creds.NodeID(pub)
	if err != nil {
		t.Fatal(err)
	}
	var authID [32]byte
	copy(authID[:], nid)
	clk := &stubClock{now: w.baseTime}
	auth := csync.NewAuthority(csync.AuthorityConfig{
		NetworkID:   w.netID,
		AuthorityID: authID,
		Store:       st,
		Clock:       clk,
	})
	popStore, err := pop.NewStore(pop.StoreConfig{
		Clock: clk,
		Rand:  rand.Reader,
	})
	if err != nil {
		t.Fatal(err)
	}
	stub := &testAuthorityStub{
		t:            t,
		world:        w,
		auth:         auth,
		pubKey:       pub,
		nodeID:       nid,
		popClock:     clk,
		popStore:     popStore,
		mode:         "ok",
		devicePub:    devPub,
		acceptedToks: []string{tok},
	}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(stub.serveHTTP))
	srv.TLS = &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{cert},
	}
	srv.StartTLS()
	stub.srv = srv
	t.Cleanup(srv.Close)
	return stub
}

func (s *testAuthorityStub) authorityWithPinKey() Authority {
	return Authority{
		URL:    s.srv.URL,
		PinKey: hex.EncodeToString(s.pubKey),
	}
}

func (s *testAuthorityStub) authorityWithPinID() Authority {
	return Authority{
		URL:   s.srv.URL,
		PinID: hex.EncodeToString(s.nodeID),
	}
}

func (s *testAuthorityStub) setBundle(raw []byte, seq uint64, opsDigestByte byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.mode = "ok"
	s.bundleRaw = bytes.Clone(raw)
	s.bundleSeq = seq
	for i := range s.opsDigest {
		s.opsDigest[i] = opsDigestByte
	}
}

func (s *testAuthorityStub) setMode(mode string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.mode = mode
}

func (s *testAuthorityStub) setTokens(toks ...string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.acceptedToks = append([]string(nil), toks...)
}

func (s *testAuthorityStub) serveHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", cborContentType)
	switch r.URL.Path {
	case csync.PathHealth:
		status, body := s.auth.HandleHealthRaw(csync.Caller{Role: csync.CallerAnonymous})
		w.WriteHeader(status)
		_, _ = w.Write(body)
		return

	case csync.PathGetBundleChallenge:
		if r.Method != http.MethodPost {
			s.writeErr(w, http.StatusMethodNotAllowed, csync.CodeBadFormat)
			return
		}
		if !strings.HasPrefix(r.Header.Get("Content-Type"), cborContentType) {
			s.writeErr(w, http.StatusUnsupportedMediaType, csync.CodeUnsupportedMediaType)
			return
		}
		authz := r.Header.Get("Authorization")
		tok, ok := strings.CutPrefix(authz, "Bearer ")

		s.mu.Lock()
		s.challengeCount++
		mode := s.mode
		devPub := s.devicePub
		toks := append([]string(nil), s.acceptedToks...)
		s.mu.Unlock()

		if mode == "http_500" {
			s.writeErr(w, http.StatusInternalServerError, csync.CodeUnavailable)
			return
		}
		if mode == "http_401" {
			s.writeErr(w, http.StatusUnauthorized, csync.CodeUnauthorized)
			return
		}
		authed := false
		if ok {
			for _, want := range toks {
				if subtle.ConstantTimeCompare([]byte(tok), []byte(want)) == 1 {
					authed = true
					break
				}
			}
		}
		if !authed {
			s.writeErr(w, http.StatusUnauthorized, csync.CodeUnauthorized)
			return
		}
		rawReq, err := io.ReadAll(io.LimitReader(r.Body, csync.MaxGetBundleChallengeRequestBytes+1))
		if err != nil || len(rawReq) > csync.MaxGetBundleChallengeRequestBytes {
			s.writeErr(w, http.StatusRequestEntityTooLarge, csync.CodePayloadTooLarge)
			return
		}
		req, err := csync.DecodeGetBundleChallengeRequest(rawReq)
		if err != nil {
			s.writeErr(w, http.StatusBadRequest, csync.Code(err))
			return
		}
		if !bytes.Equal(req.NetworkID, s.world.netID[:]) {
			s.writeErr(w, http.StatusBadRequest, csync.CodeWrongNetwork)
			return
		}
		if !bytes.Equal(req.DeviceID, s.world.deviceID) {
			s.writeErr(w, http.StatusForbidden, csync.CodeForbidden)
			return
		}
		ch, err := s.popStore.Issue(s.world.netID[:], s.world.deviceID, devPub)
		if err != nil {
			s.writeErr(w, http.StatusInternalServerError, csync.CodeUnavailable)
			return
		}
		resp := &csync.GetBundleChallengeResponse{
			Version:     csync.ProtocolVersion,
			ChallengeID: bytes.Clone(ch.ChallengeID[:]),
			Box:         ch.Box,
			ExpiresAt:   ch.ExpiresAt,
		}
		body, err := resp.Encode()
		if err != nil {
			s.writeErr(w, http.StatusInternalServerError, csync.CodeUnavailable)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(body)
		return

	case csync.PathGetBundle:
		if r.Method != http.MethodPost {
			s.writeErr(w, http.StatusMethodNotAllowed, csync.CodeBadFormat)
			return
		}
		if !strings.HasPrefix(r.Header.Get("Content-Type"), cborContentType) {
			s.writeErr(w, http.StatusUnsupportedMediaType, csync.CodeUnsupportedMediaType)
			return
		}
		rawReq, err := io.ReadAll(io.LimitReader(r.Body, csync.MaxGetBundleRequestBytes+1))
		if err != nil || len(rawReq) > csync.MaxGetBundleRequestBytes {
			s.writeErr(w, http.StatusRequestEntityTooLarge, csync.CodePayloadTooLarge)
			return
		}
		req, err := csync.DecodeGetBundleRequest(rawReq)
		if err != nil {
			s.writeErr(w, http.StatusBadRequest, csync.Code(err))
			return
		}
		authz := r.Header.Get("Authorization")
		tok, ok := strings.CutPrefix(authz, "Bearer ")

		s.mu.Lock()
		s.reqCount++
		s.lastReq = req
		s.lastAuthToken = tok
		mode := s.mode
		if mode == "expire_once" {
			s.mode = "ok"
		}
		bRaw := bytes.Clone(s.bundleRaw)
		bSeq := s.bundleSeq
		opsDig := s.opsDigest
		toks := append([]string(nil), s.acceptedToks...)
		s.mu.Unlock()

		if mode == "http_500" {
			s.writeErr(w, http.StatusInternalServerError, csync.CodeUnavailable)
			return
		}
		if mode == "http_401" {
			s.writeErr(w, http.StatusUnauthorized, csync.CodeUnauthorized)
			return
		}
		authed := false
		if ok {
			for _, want := range toks {
				if subtle.ConstantTimeCompare([]byte(tok), []byte(want)) == 1 {
					authed = true
					break
				}
			}
		}
		if !authed {
			s.writeErr(w, http.StatusUnauthorized, csync.CodeUnauthorized)
			return
		}
		if !bytes.Equal(req.NetworkID, s.world.netID[:]) {
			s.writeErr(w, http.StatusBadRequest, csync.CodeWrongNetwork)
			return
		}
		if req.Audience.Kind != csync.AudienceDevice || !bytes.Equal(req.Audience.ID, s.world.deviceID) {
			s.writeErr(w, http.StatusForbidden, csync.CodeForbidden)
			return
		}
		if req.Pop == nil {
			s.writeErr(w, http.StatusUnauthorized, csync.CodePopRequired)
			return
		}
		if mode == "expire_once" {
			s.popClock.Advance(61 * time.Second)
		}
		err = s.popStore.Verify(req.Pop.ChallengeID, req.Pop.Proof, pop.RequestBinding{
			NetworkID:       req.NetworkID,
			AudienceKind:    req.Audience.Kind,
			AudienceID:      req.Audience.ID,
			KnownSeq:        req.KnownSeq,
			KnownBundleHash: req.KnownBundleHash,
			KnownChainHead:  req.KnownChainHead,
			KnownOpsDigest:  req.KnownOpsDigest,
			KnownOpCount:    req.KnownOpCount,
		})
		if err != nil {
			if errors.Is(err, pop.ErrPopExpired) {
				s.writeErr(w, http.StatusUnauthorized, csync.CodePopExpired)
				return
			}
			s.writeErr(w, http.StatusUnauthorized, csync.CodePopInvalid)
			return
		}
		head, _ := s.auth.Store().ChainHead()
		resp := &csync.GetBundleResponse{
			Version:   csync.ProtocolVersion,
			ChainHead: bytes.Clone(head[:]),
			OpsDigest: bytes.Clone(opsDig[:]),
		}
		switch mode {
		case "stale":
			resp.Status = csync.BundleStale
		case "not_modified":
			resp.Status = csync.BundleNotModified
			resp.Seq = bSeq
		default:
			if req.KnownSeq > 0 && req.KnownSeq == bSeq && bytes.Equal(req.KnownOpsDigest, opsDig[:]) {
				resp.Status = csync.BundleNotModified
				resp.Seq = bSeq
			} else {
				resp.Status = csync.BundleOK
				resp.Bundle = bRaw
				resp.Seq = bSeq
			}
		}
		body, err := resp.Encode()
		if err != nil {
			s.writeErr(w, http.StatusInternalServerError, csync.CodeUnavailable)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(body)
		return
	default:
		s.writeErr(w, http.StatusNotFound, csync.CodeNotFound)
	}
}

func (s *testAuthorityStub) writeErr(w http.ResponseWriter, status int, code string) {
	er := &csync.ErrorResponse{Version: csync.ProtocolVersion, Code: code}
	b, _ := er.Encode()
	w.WriteHeader(status)
	_, _ = w.Write(b)
}

func TestKeygenPermissionsAndRedaction(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	pub, err := GenerateKey(dir, false)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}

	fi, err := os.Stat(KeyPath(dir))
	if err != nil {
		t.Fatal(err)
	}
	if perm := fi.Mode().Perm(); perm != 0o600 {
		t.Fatalf("key file mode = %o, want 0600", perm)
	}
	di, err := os.Stat(dir)
	if err != nil {
		t.Fatal(err)
	}
	if perm := di.Mode().Perm(); perm != 0o700 {
		t.Fatalf("state dir mode = %o, want 0700", perm)
	}

	loaded, err := LoadKey(dir)
	if err != nil {
		t.Fatalf("LoadKey: %v", err)
	}
	if loaded.Public != pub {
		t.Fatalf("loaded public key mismatch")
	}
	privHex := hex.EncodeToString(loaded.Private[:])
	if strings.Contains(loaded.String(), privHex) {
		t.Fatalf("DeviceKey.String leaked private key")
	}
	var logBuf bytes.Buffer
	slog.New(slog.NewTextHandler(&logBuf, nil)).Info("key", "k", loaded)
	if strings.Contains(logBuf.String(), privHex) {
		t.Fatalf("DeviceKey.LogValue leaked private key")
	}

	// Refuse overwrite without force.
	if _, err := GenerateKey(dir, false); !errors.Is(err, ErrKeyExists) {
		t.Fatalf("second GenerateKey(force=false) = %v, want ErrKeyExists", err)
	}
	// Force overwrites with a new key.
	pub2, err := GenerateKey(dir, true)
	if err != nil {
		t.Fatalf("GenerateKey(force=true): %v", err)
	}
	if pub2 == pub {
		t.Fatalf("forced keygen returned identical key")
	}
}

func TestInviteParseValidateAndRedact(t *testing.T) {
	w := newTestWorld(t)
	_, tok := w.bundleToken(t, 0)
	inv := &Invite{
		Version:     InviteVersion,
		NetworkID:   hex.EncodeToString(w.netID[:]),
		DeviceID:    hex.EncodeToString(w.deviceID),
		BundleToken: tok,
		Authorities: []Authority{
			{URL: "https://198.51.100.10:8443", PinKey: strings.Repeat("aa", 32)},
		},
	}
	if strings.Contains(inv.String(), tok) {
		t.Fatalf("Invite.String leaked bundle_token")
	}

	// File round-trip.
	f := filepath.Join(t.TempDir(), "invite.json")
	raw, err := json.Marshal(inv)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(f, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	gotFile, err := ParseInvite(f)
	if err != nil {
		t.Fatalf("ParseInvite(file): %v", err)
	}
	if gotFile.NetworkID != inv.NetworkID || gotFile.BundleToken != tok {
		t.Fatalf("file invite mismatch")
	}

	// URI round-trip.
	uri, err := EncodeInviteURI(inv)
	if err != nil {
		t.Fatal(err)
	}
	gotURI, err := ParseInvite(uri)
	if err != nil {
		t.Fatalf("ParseInvite(uri): %v", err)
	}
	if gotURI.DeviceID != inv.DeviceID || len(gotURI.Authorities) != 1 {
		t.Fatalf("uri invite mismatch")
	}

	// Reject insecure http:// and unpinned authorities.
	badHTTP := *inv
	badHTTP.Authorities = []Authority{{URL: "http://198.51.100.10:8443", PinKey: strings.Repeat("aa", 32)}}
	if err := badHTTP.Validate(); err == nil {
		t.Fatal("accepted http:// authority")
	}
	badUnpinned := *inv
	badUnpinned.Authorities = []Authority{{URL: "https://198.51.100.10:8443"}}
	if err := badUnpinned.Validate(); err == nil {
		t.Fatal("accepted unpinned authority without webpki=true")
	}
}

// TestAuthorityDialContextHook: an optional DialContext hook carries the
// authority connections; TLS pinning still applies on top of it.
func TestAuthorityDialContextHook(t *testing.T) {
	w := newTestWorld(t)
	_, tok := w.bundleToken(t, 0)
	stub := newTestAuthorityStub(t, w, tok, crypto.BoxPublicKey{})
	srvAddr := strings.TrimPrefix(stub.srv.URL, "https://")
	var mu sync.Mutex
	var dialed []string
	client := NewAuthorityClient()
	client.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		mu.Lock()
		dialed = append(dialed, network+" "+addr)
		mu.Unlock()
		// Whatever address is asked for, the hook decides where to go.
		var d net.Dialer
		return d.DialContext(ctx, network, srvAddr)
	}
	ctx := context.Background()
	// 192.0.2.1 (TEST-NET-1) is never dialled: the hook redirects it.
	a := Authority{URL: "https://192.0.2.1:443", PinKey: hex.EncodeToString(stub.pubKey)}
	hr, err := client.Health(ctx, a)
	if err != nil {
		t.Fatalf("Health via hook: %v", err)
	}
	if !hr.OK {
		t.Fatalf("unexpected HealthResponse: %+v", hr)
	}
	mu.Lock()
	got := slices.Clone(dialed)
	mu.Unlock()
	if len(got) == 0 || got[0] != "tcp 192.0.2.1:443" {
		t.Fatalf("hook calls: %v", got)
	}
	// The hook does not weaken pinning.
	bad := Authority{URL: "https://192.0.2.1:443", PinKey: strings.Repeat("ff", 32)}
	if _, err := client.Health(ctx, bad); err == nil {
		t.Fatal("Health via hook accepted a mismatched PinKey")
	}
	// A failing hook fails the request.
	client.DialContext = func(context.Context, string, string) (net.Conn, error) {
		return nil, errors.New("hook refused")
	}
	if _, err := client.Health(ctx, a); err == nil || !strings.Contains(err.Error(), "hook refused") {
		t.Fatalf("Health with failing hook: %v", err)
	}
}

func TestTLS13PinningAndHealth(t *testing.T) {
	w := newTestWorld(t)
	_, tok := w.bundleToken(t, 0)
	stub := newTestAuthorityStub(t, w, tok, crypto.BoxPublicKey{})
	client := NewAuthorityClient()
	ctx := context.Background()

	// PinKey matches.
	hr, err := client.Health(ctx, stub.authorityWithPinKey())
	if err != nil {
		t.Fatalf("Health(PinKey): %v", err)
	}
	if !hr.OK || hr.Version != csync.ProtocolVersion {
		t.Fatalf("unexpected HealthResponse: %+v", hr)
	}

	// PinID matches.
	if _, err := client.Health(ctx, stub.authorityWithPinID()); err != nil {
		t.Fatalf("Health(PinID): %v", err)
	}

	// Wrong PinKey fails TLS verification.
	badPinKey := Authority{URL: stub.srv.URL, PinKey: strings.Repeat("ff", 32)}
	if _, err := client.Health(ctx, badPinKey); err == nil {
		t.Fatal("Health accepted mismatched PinKey")
	}

	// Wrong PinID fails TLS verification.
	badPinID := Authority{URL: stub.srv.URL, PinID: strings.Repeat("ee", 32)}
	if _, err := client.Health(ctx, badPinID); err == nil {
		t.Fatal("Health accepted mismatched PinID")
	}

	// Non-Ed25519 certificate (ECDSA) fails pinned verification.
	ecPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.IPv4(127, 0, 0, 1)},
	}
	ecDER, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &ecPriv.PublicKey, ecPriv)
	if err != nil {
		t.Fatal(err)
	}
	ecSrv := httptest.NewUnstartedServer(http.HandlerFunc(stub.serveHTTP))
	ecSrv.TLS = &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{{Certificate: [][]byte{ecDER}, PrivateKey: ecPriv}},
	}
	ecSrv.StartTLS()
	defer ecSrv.Close()
	if _, err := client.Health(ctx, Authority{URL: ecSrv.URL, PinKey: hex.EncodeToString(stub.pubKey)}); err == nil {
		t.Fatal("Health accepted non-Ed25519 cert under PinKey")
	}
}

func TestEnrollUpdateAndTokenRotation(t *testing.T) {
	w := newTestWorld(t)
	dir := t.TempDir()
	pub, err := GenerateKey(dir, false)
	if err != nil {
		t.Fatal(err)
	}
	_, tok0 := w.bundleToken(t, 0)
	_, tok1 := w.bundleToken(t, 1)

	stub := newTestAuthorityStub(t, w, tok0, pub)
	b1 := w.makeBundle(t, bundleOpts{seq: 1, devicePub: pub, tokenGen: 0})
	stub.setBundle(b1, 1, 0x01)

	inv := &Invite{
		Version:     InviteVersion,
		NetworkID:   hex.EncodeToString(w.netID[:]),
		DeviceID:    hex.EncodeToString(w.deviceID),
		BundleToken: tok0,
		Authorities: []Authority{stub.authorityWithPinKey()},
	}

	mgr := NewManager(dir)
	mgr.Store.WithClock(func() time.Time { return w.baseTime.Add(time.Minute) })

	// Enroll fetches and verifies bundle seq=1.
	res, err := mgr.Enroll(context.Background(), inv, false)
	if err != nil {
		t.Fatalf("Enroll: %v", err)
	}
	if res.Status != UpdateUpdated || res.Seq != 1 {
		t.Fatalf("Enroll result = %+v, want updated seq=1", res)
	}

	// Verify 0600 permissions on state.json and bundle.cbor.
	for _, name := range []string{StateFileName, BundleFileName} {
		fi, err := os.Stat(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode().Perm() != 0o600 {
			t.Fatalf("%s mode = %o, want 0600", name, fi.Mode().Perm())
		}
	}

	// Second update with unchanged authority -> not_modified.
	res2, err := mgr.Update(context.Background())
	if err != nil {
		t.Fatalf("Update (unchanged): %v", err)
	}
	if res2.Status != UpdateNotModified || res2.Seq != 1 {
		t.Fatalf("Update unchanged = %+v, want not_modified seq=1", res2)
	}

	// Authority issues seq=2 carrying rotated bundle_token (gen 1) while still
	// accepting gen 0 during g_grace.
	b2 := w.makeBundle(t, bundleOpts{seq: 2, devicePub: pub, tokenGen: 1, entryIPByte: 5})
	stub.setTokens(tok0, tok1)
	stub.setBundle(b2, 2, 0x02)

	res3, err := mgr.Update(context.Background())
	if err != nil {
		t.Fatalf("Update (seq=2): %v", err)
	}
	if res3.Status != UpdateUpdated || res3.Seq != 2 || !res3.TokenUpdated {
		t.Fatalf("Update seq=2 = %+v, want updated seq=2 TokenUpdated=true", res3)
	}

	// Authority drops old gen 0 token; client must authenticate using rotated gen 1 token.
	stub.setTokens(tok1)
	b3 := w.makeBundle(t, bundleOpts{seq: 3, devicePub: pub, tokenGen: 1, entryIPByte: 6})
	stub.setBundle(b3, 3, 0x03)

	res4, err := mgr.Update(context.Background())
	if err != nil {
		t.Fatalf("Update after token rotation: %v", err)
	}
	if res4.Status != UpdateUpdated || res4.Seq != 3 {
		t.Fatalf("Update seq=3 = %+v, want updated seq=3", res4)
	}
	if stub.lastAuthToken != tok1 {
		t.Fatalf("authority saw wrong token after rotation")
	}
}

func TestBundleUpdateRejectsBadAndOldBundles(t *testing.T) {
	w := newTestWorld(t)
	dir := t.TempDir()
	pub, err := GenerateKey(dir, false)
	if err != nil {
		t.Fatal(err)
	}
	_, otherPub, err := crypto.GenerateBoxKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_, tok := w.bundleToken(t, 0)

	stub := newTestAuthorityStub(t, w, tok, pub)
	goodB2 := w.makeBundle(t, bundleOpts{seq: 2, devicePub: pub, tokenGen: 0, entryIPByte: 10})
	stub.setBundle(goodB2, 2, 0x02)

	inv := &Invite{
		Version:     InviteVersion,
		NetworkID:   hex.EncodeToString(w.netID[:]),
		DeviceID:    hex.EncodeToString(w.deviceID),
		BundleToken: tok,
		Authorities: []Authority{stub.authorityWithPinKey()},
	}
	mgr := NewManager(dir)
	mgr.Store.WithClock(func() time.Time { return w.baseTime.Add(time.Minute) })
	if _, err := mgr.Enroll(context.Background(), inv, false); err != nil {
		t.Fatalf("Enroll: %v", err)
	}

	origBundle, err := mgr.Store.LoadActiveBundleRaw()
	if err != nil {
		t.Fatal(err)
	}
	origState, err := mgr.Store.LoadState()
	if err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name     string
		raw      []byte
		seq      uint64
		wantCode string
	}{
		{
			name:     "bad_signature",
			raw:      w.makeBundle(t, bundleOpts{seq: 3, devicePub: pub, corruptSig: true}),
			seq:      3,
			wantCode: bundle.CodeBadSignature,
		},
		{
			name:     "unauthorized_issuer",
			raw:      w.makeBundle(t, bundleOpts{seq: 3, devicePub: pub, signer: &w.noScope}),
			seq:      3,
			wantCode: bundle.CodeUnauthorizedIssuer,
		},
		{
			name:     "rollback_older_seq",
			raw:      w.makeBundle(t, bundleOpts{seq: 1, devicePub: pub}),
			seq:      1,
			wantCode: bundle.CodeRollback,
		},
		{
			name:     "seq_conflict_different_hash",
			raw:      w.makeBundle(t, bundleOpts{seq: 2, devicePub: pub, entryIPByte: 99}),
			seq:      2,
			wantCode: bundle.CodeSeqConflict,
		},
		{
			name:     "expired_bundle",
			raw:      w.makeBundle(t, bundleOpts{seq: 3, devicePub: pub, created: w.baseTime.Add(-2 * time.Hour), notAfter: w.baseTime.Add(-time.Hour)}),
			seq:      3,
			wantCode: bundle.CodeExpired,
		},
		{
			name:     "wrong_network",
			raw:      w.makeBundle(t, bundleOpts{seq: 3, devicePub: pub, networkID: bytes.Repeat([]byte{0x99}, 32)}),
			seq:      3,
			wantCode: bundle.CodeWrongNetwork,
		},
		{
			name:     "wrong_device_box_key",
			raw:      w.makeBundle(t, bundleOpts{seq: 3, devicePub: otherPub}),
			seq:      3,
			wantCode: bundle.CodeViewOpenFailed,
		},
		{
			name:     "corrupt_cbor",
			raw:      []byte{0xff, 0x00, 0x01},
			seq:      3,
			wantCode: "malformed",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			stub.setBundle(tc.raw, tc.seq, 0x20)
			_, err := mgr.Update(context.Background())
			if err == nil {
				t.Fatalf("expected Update to reject %s", tc.name)
			}
			if !strings.Contains(err.Error(), tc.wantCode) {
				t.Fatalf("error = %v, want code %q", err, tc.wantCode)
			}
			// Active bundle and state must remain byte-for-byte identical.
			curBundle, err := mgr.Store.LoadActiveBundleRaw()
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(curBundle, origBundle) {
				t.Fatalf("active bundle was modified on rejected %s", tc.name)
			}
			curState, err := mgr.Store.LoadState()
			if err != nil {
				t.Fatal(err)
			}
			if curState.Bundle.Seq != origState.Bundle.Seq || curState.Bundle.BundleHash != origState.Bundle.BundleHash {
				t.Fatalf("state metadata changed on rejected %s", tc.name)
			}
		})
	}
}

func TestAuthorityFailoverOnEnrollAndUpdate(t *testing.T) {
	w := newTestWorld(t)
	dir := t.TempDir()
	pub, err := GenerateKey(dir, false)
	if err != nil {
		t.Fatal(err)
	}
	_, tok := w.bundleToken(t, 0)

	// Authority 1: down (closed server).
	a1 := newTestAuthorityStub(t, w, tok, pub)
	a1Auth := a1.authorityWithPinKey()
	a1.srv.Close()

	// Authority 2: stale.
	a2 := newTestAuthorityStub(t, w, tok, pub)
	a2.setMode("stale")

	// Authority 3: serves tampered bundle (bad signature).
	a3 := newTestAuthorityStub(t, w, tok, pub)
	badB := w.makeBundle(t, bundleOpts{seq: 2, devicePub: pub, corruptSig: true})
	a3.setBundle(badB, 2, 0xaa)

	// Authority 4: healthy authority with PinID.
	a4 := newTestAuthorityStub(t, w, tok, pub)
	b1 := w.makeBundle(t, bundleOpts{seq: 1, devicePub: pub, entryIPByte: 11})
	a4.setBundle(b1, 1, 0x01)

	inv := &Invite{
		Version:     InviteVersion,
		NetworkID:   hex.EncodeToString(w.netID[:]),
		DeviceID:    hex.EncodeToString(w.deviceID),
		BundleToken: tok,
		Authorities: []Authority{
			a1Auth,
			a2.authorityWithPinKey(),
			a3.authorityWithPinKey(),
			a4.authorityWithPinID(),
		},
	}

	mgr := NewManager(dir)
	mgr.Store.WithClock(func() time.Time { return w.baseTime.Add(time.Minute) })

	// Enroll fails over past closed a1, stale a2, bad-sig a3 -> succeeds on a4!
	res, err := mgr.Enroll(context.Background(), inv, false)
	if err != nil {
		t.Fatalf("Enroll failover: %v", err)
	}
	if res.Seq != 1 || res.AuthorityURL != a4.srv.URL {
		t.Fatalf("Enroll failover = %+v, want seq=1 from a4", res)
	}

	// Update fails over past closed a1, stale a2, bad-sig a3 -> fetches seq=2 from a4!
	b2 := w.makeBundle(t, bundleOpts{seq: 2, devicePub: pub, entryIPByte: 12})
	a4.setBundle(b2, 2, 0x02)
	res2, err := mgr.Update(context.Background())
	if err != nil {
		t.Fatalf("Update failover: %v", err)
	}
	if res2.Status != UpdateUpdated || res2.Seq != 2 || res2.AuthorityURL != a4.srv.URL {
		t.Fatalf("Update failover = %+v, want seq=2 from a4", res2)
	}
}

func TestOfflineOperationWithLastGoodBundle(t *testing.T) {
	w := newTestWorld(t)
	dir := t.TempDir()
	pub, err := GenerateKey(dir, false)
	if err != nil {
		t.Fatal(err)
	}
	_, tok := w.bundleToken(t, 0)

	stub := newTestAuthorityStub(t, w, tok, pub)
	b1 := w.makeBundle(t, bundleOpts{
		seq:       1,
		devicePub: pub,
		created:   w.baseTime,
		notAfter:  w.baseTime.Add(24 * time.Hour),
	})
	stub.setBundle(b1, 1, 0x01)

	inv := &Invite{
		Version:     InviteVersion,
		NetworkID:   hex.EncodeToString(w.netID[:]),
		DeviceID:    hex.EncodeToString(w.deviceID),
		BundleToken: tok,
		Authorities: []Authority{stub.authorityWithPinKey()},
	}
	now := w.baseTime.Add(time.Minute)
	mgr := NewManager(dir)
	mgr.Store.WithClock(func() time.Time { return now })
	if _, err := mgr.Enroll(context.Background(), inv, false); err != nil {
		t.Fatal(err)
	}

	// Go completely offline and move clock past NotAfter.
	stub.srv.Close()
	now = w.baseTime.Add(48 * time.Hour)

	if _, err := mgr.Update(context.Background()); err == nil {
		t.Fatal("Update succeeded while all authorities are down")
	}

	// Client keeps working offline with the last good active bundle.
	active, err := mgr.Store.LoadActiveVerified()
	if err != nil {
		t.Fatalf("LoadActiveVerified offline: %v", err)
	}
	if active.Verified.Bundle.Seq != 1 {
		t.Fatalf("active seq = %d, want 1", active.Verified.Bundle.Seq)
	}
	if !active.SoftExpired {
		t.Fatal("expected SoftExpired=true when past NotAfter")
	}
	if len(active.Verified.Creds.Creds) != 1 {
		t.Fatalf("expected decrypted creds offline, got %d", len(active.Verified.Creds.Creds))
	}
}

func TestImportFileAndPinVerification(t *testing.T) {
	w := newTestWorld(t)
	dir := t.TempDir()
	pub, err := GenerateKey(dir, false)
	if err != nil {
		t.Fatal(err)
	}

	b1 := w.makeBundle(t, bundleOpts{seq: 1, devicePub: pub, entryIPByte: 21})
	b2 := w.makeBundle(t, bundleOpts{seq: 2, devicePub: pub, entryIPByte: 22})
	bBad := w.makeBundle(t, bundleOpts{seq: 3, devicePub: pub, corruptSig: true})

	f1 := filepath.Join(t.TempDir(), "b1.cbor")
	f2 := filepath.Join(t.TempDir(), "b2.cbor")
	fBad := filepath.Join(t.TempDir(), "bad.cbor")
	for _, p := range []struct {
		path string
		data []byte
	}{{f1, b1}, {f2, b2}, {fBad, bBad}} {
		if err := os.WriteFile(p.path, p.data, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	mgr := NewManager(dir)
	mgr.Store.WithClock(func() time.Time { return w.baseTime.Add(time.Minute) })

	// Before enroll, ImportFileWithPin requires explicit network_id + device_id.
	if _, err := mgr.ImportFileWithPin(f1, "", ""); !errors.Is(err, ErrNotEnrolled) {
		t.Fatalf("ImportFileWithPin without pin = %v, want ErrNotEnrolled", err)
	}

	netHex := hex.EncodeToString(w.netID[:])
	devHex := hex.EncodeToString(w.deviceID)
	res1, err := mgr.ImportFileWithPin(f1, netHex, devHex)
	if err != nil {
		t.Fatalf("ImportFileWithPin(b1): %v", err)
	}
	if res1.Result != bundle.ResultOK || res1.Seq != 1 {
		t.Fatalf("res1 = %+v, want ok seq=1", res1)
	}

	// Re-importing identical active bundle returns ResultDuplicate.
	resDup, err := mgr.ImportFile(f1)
	if err != nil {
		t.Fatalf("ImportFile duplicate: %v", err)
	}
	if resDup.Result != bundle.ResultDuplicate {
		t.Fatalf("duplicate result = %q, want %q", resDup.Result, bundle.ResultDuplicate)
	}

	// Upgrading via file to seq=2 succeeds.
	res2, err := mgr.ImportFile(f2)
	if err != nil {
		t.Fatalf("ImportFile(b2): %v", err)
	}
	if res2.Result != bundle.ResultOK || res2.Seq != 2 {
		t.Fatalf("res2 = %+v, want ok seq=2", res2)
	}

	// Older bundle b1 (seq=1) is rejected as rollback; b2 stays active.
	if _, err := mgr.ImportFile(f1); bundle.Code(err) != bundle.CodeRollback {
		t.Fatalf("ImportFile rollback err = %v, want %s", err, bundle.CodeRollback)
	}
	// Tampered bundle is rejected; b2 stays active.
	if _, err := mgr.ImportFile(fBad); bundle.Code(err) != bundle.CodeBadSignature {
		t.Fatalf("ImportFile bad sig err = %v, want %s", err, bundle.CodeBadSignature)
	}

	active, err := mgr.Store.LoadActiveVerified()
	if err != nil {
		t.Fatal(err)
	}
	if active.Verified.Bundle.Seq != 2 {
		t.Fatalf("active seq = %d, want 2", active.Verified.Bundle.Seq)
	}
}

func TestChainForkResolution(t *testing.T) {
	w := newTestWorld(t)
	dir := t.TempDir()
	pub, err := GenerateKey(dir, false)
	if err != nil {
		t.Fatal(err)
	}

	// Create a longer winning fork branching off after addIssuer (w.aums[:2]).
	aum1, err := chain.Decode(w.aums[1])
	if err != nil {
		t.Fatal(err)
	}
	h1, err := aum1.Hash()
	if err != nil {
		t.Fatal(err)
	}
	kA, err := crypto.NewKeyFromSeed(bytes.Repeat([]byte{0x44}, crypto.SeedSize))
	if err != nil {
		t.Fatal(err)
	}
	kB, err := crypto.NewKeyFromSeed(bytes.Repeat([]byte{0x45}, crypto.SeedSize))
	if err != nil {
		t.Fatal(err)
	}
	makeAdd := func(prev []byte, k crypto.PrivateKey, ts uint64, lbl string) ([]byte, chain.Hash) {
		p := k.Public()
		a := &chain.AUM{
			Version: 1,
			Kind:    chain.KindAddKey,
			Prev:    prev,
			Key: &chain.KeyDef{
				Type: chain.KeyTypeEd25519, Public: p[:],
				Role: chain.RoleAdmin, Weight: 10, Scopes: []string{"nodes:write"}, Label: lbl,
			},
			Created: ts,
		}
		if err := a.Sign(w.root); err != nil {
			t.Fatal(err)
		}
		raw, err := a.Encode()
		if err != nil {
			t.Fatal(err)
		}
		h, err := a.Hash()
		if err != nil {
			t.Fatal(err)
		}
		return raw, h
	}
	t0 := hlc.New(w.baseTime.Add(-12*time.Hour).UnixMilli(), 0).Uint64()
	fork1Raw, fork1Hash := makeAdd(h1[:], kA, t0+10, "fork-a")
	fork2Raw, fork2Hash := makeAdd(fork1Hash[:], kB, t0+11, "fork-b")
	winningChain := [][]byte{w.aums[0], w.aums[1], fork1Raw, fork2Raw}

	// Install bundle seq=1 on the shorter (losing) branch w.aums.
	bLosing := w.makeBundle(t, bundleOpts{seq: 1, devicePub: pub})
	bWinning := w.makeBundle(t, bundleOpts{
		seq:         2,
		devicePub:   pub,
		aums:        winningChain,
		chainHead:   fork2Hash[:],
		entryIPByte: 30,
	})

	st := NewStore(dir).WithClock(func() time.Time { return w.baseTime.Add(time.Minute) })
	key, err := LoadKey(dir)
	if err != nil {
		t.Fatal(err)
	}
	state := &State{
		Version:   stateFileVersion,
		NetworkID: hex.EncodeToString(w.netID[:]),
		DeviceID:  hex.EncodeToString(w.deviceID),
	}
	if _, err := st.VerifyAndInstall(bLosing, state, key, nil, 0); err != nil {
		t.Fatalf("install losing branch: %v", err)
	}
	state, err = st.LoadState()
	if err != nil {
		t.Fatal(err)
	}
	// Candidate on winning branch resolves chain_diverged and is accepted.
	res, err := st.VerifyAndInstall(bWinning, state, key, nil, 0)
	if err != nil {
		t.Fatalf("expected winning fork branch to be accepted: %v", err)
	}
	if res.Seq != 2 || res.ChainHead != fork2Hash {
		t.Fatalf("unexpected winning fork result: %+v", res)
	}

	// Candidate on losing branch with higher seq is rejected as stale_chain.
	state, err = st.LoadState()
	if err != nil {
		t.Fatal(err)
	}
	bLosingNewerSeq := w.makeBundle(t, bundleOpts{seq: 3, devicePub: pub})
	if _, err := st.VerifyAndInstall(bLosingNewerSeq, state, key, nil, 0); bundle.Code(err) != bundle.CodeStaleChain {
		t.Fatalf("losing branch err = %v, want %s", err, bundle.CodeStaleChain)
	}
}

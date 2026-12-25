package androidvpn

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"math"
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

	"meshvpn.local/client/agent"
	"meshvpn.local/client/engine"
	"meshvpn.local/client/enroll"
	"meshvpn.local/client/pathconf"
	"meshvpn.local/core/bundle"
	"meshvpn.local/core/chain"
	"meshvpn.local/core/crypto"
	"meshvpn.local/core/env"
	"meshvpn.local/core/hlc"
	"meshvpn.local/core/path"
	"meshvpn.local/core/pop"
	csync "meshvpn.local/core/sync"
)

type stepWait struct {
	d    time.Duration
	fire chan time.Time
}

type stepClock struct {
	asked chan stepWait
}

func newStepClock() *stepClock {
	return &stepClock{asked: make(chan stepWait, 4)}
}

func (c *stepClock) After(d time.Duration) <-chan time.Time {
	w := stepWait{d: d, fire: make(chan time.Time, 1)}
	c.asked <- w
	return w.fire
}

func waitStep(t *testing.T, clk *stepClock, label string) stepWait {
	t.Helper()
	select {
	case w := <-clk.asked:
		return w
	case <-time.After(5 * time.Second):
		t.Fatalf("timed out waiting for updater clock (%s)", label)
		return stepWait{}
	}
}

type testEnvClock struct{}

func (testEnvClock) Now() int64                        { return time.Now().UnixMilli() }
func (testEnvClock) AfterFunc(int64, func()) env.Timer { return testNoopTimer{} }

type testNoopTimer struct{}

func (testNoopTimer) Stop() bool { return false }

type bundleFixture struct {
	root      crypto.PrivateKey
	issuer    crypto.PrivateKey
	aums      [][]byte
	netID     chain.Hash
	chainHead chain.Hash
	userID    []byte
	deviceID  []byte
	subSecret []byte
}

func newBundleFixture(t *testing.T) *bundleFixture {
	t.Helper()
	mk := func(b byte) crypto.PrivateKey {
		k, err := crypto.NewKeyFromSeed(bytes.Repeat([]byte{b}, crypto.SeedSize))
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	root := mk(0x14)
	issuer := mk(0x25)
	aumTime := hlc.New(time.Now().Add(-24*time.Hour).UnixMilli(), 0).Uint64()

	rp := root.Public()
	gen := &chain.AUM{
		Version: 1,
		Kind:    chain.KindGenesis,
		Key:     &chain.KeyDef{Type: chain.KeyTypeEd25519, Public: rp[:], Role: chain.RoleRoot, Weight: 100, Scopes: []string{chain.ScopeChain}, Label: "root"},
		Params:  &chain.Params{NetworkName: "androidvpn-test", ChainThreshold: 100},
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

	ip := issuer.Public()
	add := &chain.AUM{
		Version: 1,
		Kind:    chain.KindAddKey,
		Prev:    netID[:],
		Key:     &chain.KeyDef{Type: chain.KeyTypeEd25519, Public: ip[:], Role: chain.RoleService, Weight: 0, Scopes: []string{bundle.ScopeBundleIssue}, Label: "issuer"},
		Created: aumTime + 1,
	}
	if err := add.Sign(root); err != nil {
		t.Fatal(err)
	}
	addRaw, err := add.Encode()
	if err != nil {
		t.Fatal(err)
	}
	head, err := add.Hash()
	if err != nil {
		t.Fatal(err)
	}

	return &bundleFixture{
		root:      root,
		issuer:    issuer,
		aums:      [][]byte{genRaw, addRaw},
		netID:     netID,
		chainHead: head,
		userID:    bytes.Repeat([]byte{0x44}, 16),
		deviceID:  []byte("android-device-01"),
		subSecret: bytes.Repeat([]byte{0x55}, 32),
	}
}

func (f *bundleFixture) token(t *testing.T) ([]byte, string) {
	t.Helper()
	raw, tok, err := csync.BundleToken(f.subSecret, f.userID, f.deviceID)
	if err != nil {
		t.Fatal(err)
	}
	return raw, tok
}

type bundleBuildOpts struct {
	seq        uint64
	entryByte  byte
	extraEntry byte // if non-zero, adds entry-2/reality at 198.51.100.<extraEntry>
	probeByte  byte // if non-zero, sets ProbeSink to 192.0.2.<probeByte>:18480
	corruptSig bool
	noCreds    bool
}

func (f *bundleFixture) makeBundle(t *testing.T, devPub crypto.BoxPublicKey, opts bundleBuildOpts) []byte {
	t.Helper()
	now := time.Now()
	probeIP := []byte{192, 0, 2, 10}
	if opts.probeByte != 0 {
		probeIP[3] = opts.probeByte
	}
	mkNode := func(name string, ipByte byte, overlayByte byte) bundle.ModelNode {
		return bundle.ModelNode{
			Ref:     []byte(name),
			Overlay: []byte{0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, overlayByte},
			Public: []bundle.ModelEndpoint{
				{
					Ref:     []byte(name + "/reality"),
					Bucket:  []byte("default"),
					Address: []byte{198, 51, 100, ipByte},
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
		}
	}

	nodes := []bundle.ModelNode{mkNode("entry-1", opts.entryByte, 1)}
	if opts.extraEntry != 0 {
		nodes = append(nodes, mkNode("entry-2", opts.extraEntry, 2))
	}
	model := &bundle.Model{
		Nodes: nodes,
		Tactics: bundle.Tactics{
			SoftExpiryMs: 24 * 3600 * 1000,
			Switching:    bundle.Switching{MaxHops: 3},
		},
		ProbeSink: &bundle.ProbeSink{Address: probeIP, Port: 18480},
	}
	view, err := bundle.Project(model, bundle.VariantLogical, f.deviceID, []byte("default"))
	if err != nil {
		t.Fatal(err)
	}
	tokRaw, _ := f.token(t)
	var nodeCreds []bundle.NodeCred
	if !opts.noCreds {
		nodeCreds = append(nodeCreds, bundle.NodeCred{Target: []byte("entry-1/reality"), Secret: bytes.Repeat([]byte{0x66}, 16)})
		if opts.extraEntry != 0 {
			nodeCreds = append(nodeCreds, bundle.NodeCred{Target: []byte("entry-2/reality"), Secret: bytes.Repeat([]byte{0x77}, 16)})
		}
	}
	dc := &bundle.DeviceCreds{
		Version:     1,
		DeviceID:    bytes.Clone(f.deviceID),
		Creds:       nodeCreds,
		BundleToken: tokRaw,
	}
	sealedView, err := bundle.SealDeviceView(rand.Reader, devPub, f.netID[:], opts.seq, view)
	if err != nil {
		t.Fatal(err)
	}
	sealedCreds, err := bundle.SealDeviceCreds(rand.Reader, devPub, f.netID[:], opts.seq, dc)
	if err != nil {
		t.Fatal(err)
	}
	b := &bundle.NetworkBundle{
		Version:     1,
		NetworkID:   bytes.Clone(f.netID[:]),
		Audience:    bundle.Audience{Kind: bundle.AudienceDevice, ID: bytes.Clone(f.deviceID)},
		Seq:         opts.seq,
		Created:     hlc.New(now.Add(-time.Minute).UnixMilli(), 0).Uint64(),
		NotAfter:    hlc.New(now.Add(24*time.Hour).UnixMilli(), 0).Uint64(),
		Chain:       f.aums,
		ChainHead:   bytes.Clone(f.chainHead[:]),
		SealedView:  sealedView,
		DeviceCreds: sealedCreds,
	}
	if err := b.Sign(f.issuer); err != nil {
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

func startTestAuthority(t *testing.T, f *bundleFixture, tok string, devPub crypto.BoxPublicKey) (*httptest.Server, enroll.Authority, func(raw []byte, seq uint64)) {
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
	popStore, err := pop.NewStore(pop.StoreConfig{
		Clock: testEnvClock{},
		Rand:  rand.Reader,
	})
	if err != nil {
		t.Fatal(err)
	}

	var mu sync.Mutex
	var curRaw []byte
	var curSeq uint64

	writeErr := func(w http.ResponseWriter, status int, code string) {
		er := &csync.ErrorResponse{Version: 1, Code: code}
		b, _ := er.Encode()
		w.WriteHeader(status)
		_, _ = w.Write(b)
	}

	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/cbor")
		if r.Header.Get("Authorization") != "Bearer "+tok {
			writeErr(w, http.StatusUnauthorized, csync.CodeUnauthorized)
			return
		}
		switch r.URL.Path {
		case csync.PathGetBundleChallenge:
			reqRaw, _ := io.ReadAll(io.LimitReader(r.Body, csync.MaxGetBundleChallengeRequestBytes+1))
			chReq, err := csync.DecodeGetBundleChallengeRequest(reqRaw)
			if err != nil {
				writeErr(w, http.StatusBadRequest, csync.Code(err))
				return
			}
			ch, err := popStore.Issue(chReq.NetworkID, chReq.DeviceID, devPub)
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
		case csync.PathGetBundle:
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
			raw := bytes.Clone(curRaw)
			seq := curSeq
			mu.Unlock()
			resp := &csync.GetBundleResponse{
				Version:   1,
				ChainHead: bytes.Clone(f.chainHead[:]),
				OpsDigest: bytes.Repeat([]byte{byte(seq % 251)}, 32),
			}
			if req.KnownSeq == seq && seq > 0 {
				resp.Status = csync.BundleNotModified
			} else {
				resp.Status = csync.BundleOK
				resp.Bundle = raw
			}
			b, _ := resp.Encode()
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(b)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	srv.TLS = &tls.Config{
		MinVersion: tls.VersionTLS13,
		Certificates: []tls.Certificate{{
			Certificate: [][]byte{der},
			PrivateKey:  priv,
		}},
	}
	srv.StartTLS()
	t.Cleanup(srv.Close)

	auth := enroll.Authority{
		URL:    srv.URL,
		PinKey: hex.EncodeToString(pub),
	}
	setBundle := func(raw []byte, seq uint64) {
		mu.Lock()
		curRaw = bytes.Clone(raw)
		curSeq = seq
		mu.Unlock()
	}
	return srv, auth, setBundle
}

// resolvingDataplane implements path.Dataplane using the engine's actual
// HopResolver and ProbeTargetFor callbacks, so tests verify that a bundle
// update reaches the real agent AND the engine's resolver together.
type resolvingDataplane struct {
	resolver       engine.HopResolver
	probeTargetFor func(path.PathID) string

	mu          sync.Mutex
	active      map[path.PathID][]json.RawMessage
	probeTarget map[path.PathID]string
	ensureCalls [][]path.PathID
	failBuild   func(id path.PathID, hops []json.RawMessage) error
	events      chan path.Event
	closed      bool
}

func newResolvingDataplane(resolver engine.HopResolver, probeTargetFor func(path.PathID) string) *resolvingDataplane {
	return &resolvingDataplane{
		resolver:       resolver,
		probeTargetFor: probeTargetFor,
		active:         make(map[path.PathID][]json.RawMessage),
		probeTarget:    make(map[path.PathID]string),
		events:         make(chan path.Event, 64),
	}
}

func (d *resolvingDataplane) EnsurePaths(_ context.Context, specs []path.PathSpec) error {
	d.mu.Lock()
	defer d.mu.Unlock()

	ids := make([]path.PathID, len(specs))
	want := make(map[path.PathID]bool, len(specs))
	for i, s := range specs {
		ids[i] = s.ID
		want[s.ID] = true
	}
	d.ensureCalls = append(d.ensureCalls, ids)

	// Remove unlisted paths, matching engine.meshOutbound.ensurePaths.
	for id := range d.active {
		if !want[id] {
			delete(d.active, id)
			delete(d.probeTarget, id)
		}
	}
	// Build newly added (or removed-then-rebuilt) paths using the engine's
	// HopResolver and ProbeTargetFor, exactly as meshOutbound does.
	for _, s := range specs {
		if _, exists := d.active[s.ID]; exists {
			continue
		}
		hops, err := d.resolver(s)
		if err != nil {
			return err
		}
		if d.failBuild != nil {
			if err := d.failBuild(s.ID, hops); err != nil {
				return err
			}
		}
		d.active[s.ID] = hops
		if d.probeTargetFor != nil {
			d.probeTarget[s.ID] = d.probeTargetFor(s.ID)
		}
	}
	return nil
}

func (d *resolvingDataplane) Probe(_ context.Context, _ path.PathID, spec path.ProbeSpec) (path.ProbeID, error) {
	return spec.ID, nil
}
func (d *resolvingDataplane) CloseConn(path.ConnID, path.ReasonCode) error { return nil }
func (d *resolvingDataplane) ClosePath(path.PathID, path.ReasonCode) error { return nil }
func (d *resolvingDataplane) Migrate(path.ConnID, path.PathID) error       { return path.ErrUnsupported }
func (d *resolvingDataplane) Events() <-chan path.Event                    { return d.events }
func (d *resolvingDataplane) closeEvents() {
	d.mu.Lock()
	if !d.closed {
		d.closed = true
		close(d.events)
	}
	d.mu.Unlock()
}

func (d *resolvingDataplane) activeHops(id path.PathID) ([]json.RawMessage, bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	h, ok := d.active[id]
	return h, ok
}

func (d *resolvingDataplane) activeProbeTarget(id path.PathID) string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.probeTarget[id]
}

func (d *resolvingDataplane) activeCount() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return len(d.active)
}

func (d *resolvingDataplane) ensureCount() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return len(d.ensureCalls)
}

// agentTestRuntime pairs a real agent.Agent with resolvingDataplane so tests
// exercise real agent.SetPaths + liveConfig.resolver + liveConfig.probeTargetFor.
type agentTestRuntime struct {
	agent       *agent.Agent
	dp          *resolvingDataplane
	controlAddr string
}

func (rt *agentTestRuntime) Start() error { return rt.agent.Start(rt.dp) }
func (rt *agentTestRuntime) Shutdown() error {
	rt.agent.Stop()
	rt.dp.closeEvents()
	return nil
}
func (rt *agentTestRuntime) Dropped() uint64 { return 0 }
func (rt *agentTestRuntime) SetPaths(ctx context.Context, cands []path.Candidate, rebuild []path.PathID) error {
	return rt.agent.SetPaths(ctx, cands, rebuild)
}
func (rt *agentTestRuntime) ControlAddr() string { return rt.controlAddr }

func startTestConnectProxy(t *testing.T, wantUser, wantPass string) (addr string, hits func() int) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	wantAuth := "Basic " + base64.StdEncoding.EncodeToString([]byte(wantUser+":"+wantPass))
	var mu sync.Mutex
	var count int

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer func() { _ = conn.Close() }()
				br := bufio.NewReader(conn)
				req, err := http.ReadRequest(br)
				if err != nil {
					return
				}
				if req.Method != http.MethodConnect || req.Header.Get("Proxy-Authorization") != wantAuth {
					_, _ = io.WriteString(conn, "HTTP/1.1 407 Proxy Authentication Required\r\n\r\n")
					return
				}
				upstream, err := net.DialTimeout("tcp", req.Host, 5*time.Second)
				if err != nil {
					_, _ = io.WriteString(conn, "HTTP/1.1 502 Bad Gateway\r\n\r\n")
					return
				}
				defer func() { _ = upstream.Close() }()
				mu.Lock()
				count++
				mu.Unlock()
				_, _ = io.WriteString(conn, "HTTP/1.1 200 Connection Established\r\n\r\n")
				done := make(chan struct{}, 2)
				go func() { _, _ = io.Copy(upstream, br); done <- struct{}{} }()
				go func() { _, _ = io.Copy(conn, upstream); done <- struct{}{} }()
				<-done
			}(c)
		}
	}()

	return ln.Addr().String(), func() int {
		mu.Lock()
		defer mu.Unlock()
		return count
	}
}

// TestBackgroundUpdateReachesAgentAndResolver verifies that the background
// enroll.Updater fetches a newer signed bundle and updates both the running
// agent (SetPaths) and the engine's HopResolver / ProbeTargetFor together.
func TestBackgroundUpdateReachesAgentAndResolver(t *testing.T) {
	f := newBundleFixture(t)
	stateDir := filepath.Join(t.TempDir(), "state")
	devPub, err := enroll.GenerateKey(stateDir, false)
	if err != nil {
		t.Fatal(err)
	}
	_, tok := f.token(t)
	_, auth, setBundle := startTestAuthority(t, f, tok, devPub)
	setBundle(f.makeBundle(t, devPub, bundleBuildOpts{seq: 1, entryByte: 10, probeByte: 10}), 1)

	inv := &enroll.Invite{
		Version:     enroll.InviteVersion,
		NetworkID:   hex.EncodeToString(f.netID[:]),
		DeviceID:    hex.EncodeToString(f.deviceID),
		BundleToken: tok,
		Authorities: []enroll.Authority{auth},
	}
	if _, err := enroll.NewManager(stateDir).Enroll(context.Background(), inv, false); err != nil {
		t.Fatalf("Enroll: %v", err)
	}

	clk := newStepClock()
	var gotEngCfg engine.Config
	var dp *resolvingDataplane
	var ag *agent.Agent

	r := NewRunner()
	r.updaterClock = clk
	r.updateJitter = -1
	r.newRuntime = func(engCfg engine.Config, cfg *pathconf.File) (runtimeHandle, statusSource, error) {
		gotEngCfg = engCfg
		ag = agent.New(agent.Config{}, cfg.Candidates())
		dp = newResolvingDataplane(engCfg.Resolver, engCfg.ProbeTargetFor)
		return &agentTestRuntime{agent: ag, dp: dp}, ag, nil
	}

	cfg := &Config{
		TunFD:                 12,
		StateDir:              stateDir,
		UpdateIntervalSeconds: 60,
	}
	if err := r.Start(cfg, &fakeProtector{}); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer func() {
		if err := r.Stop(); err != nil {
			t.Errorf("Stop: %v", err)
		}
	}()

	// Control proxy must be configured for enrolled bundle sessions.
	if gotEngCfg.Control == nil || gotEngCfg.Control.Listen != "127.0.0.1:0" || gotEngCfg.Control.Username == "" || gotEngCfg.Control.Password == "" {
		t.Fatalf("Control config = %+v, want loopback with credentials", gotEngCfg.Control)
	}

	// Initial bundle seq 1 active on both agent and resolver.
	if st := r.Status(); st.BundleSeq != 1 {
		t.Fatalf("initial BundleSeq = %d, want 1", st.BundleSeq)
	}
	hops1, ok := dp.activeHops("entry-1/reality")
	if !ok || !bytes.Contains(hops1[0], []byte("198.51.100.10")) {
		t.Fatalf("initial hops = %s (ok=%v), want 198.51.100.10", hops1, ok)
	}
	if got := dp.activeProbeTarget("entry-1/reality"); got != "192.0.2.10:18480" {
		t.Fatalf("initial probe target = %q, want 192.0.2.10:18480", got)
	}

	// Round 1: authority still at seq 1 -> not_modified, no extra EnsurePaths.
	ensureBefore := dp.ensureCount()
	w := waitStep(t, clk, "round 1")
	if w.d != 60*time.Second {
		t.Fatalf("first wait = %v, want 60s", w.d)
	}
	w.fire <- time.Time{}
	w = waitStep(t, clk, "round 2")
	if dp.ensureCount() != ensureBefore {
		t.Fatalf("EnsurePaths called on not_modified: got %d, want %d", dp.ensureCount(), ensureBefore)
	}

	// Publish signed bundle seq 2: entry-1 moves IP, entry-2 added, probe sink changes.
	setBundle(f.makeBundle(t, devPub, bundleBuildOpts{seq: 2, entryByte: 11, extraEntry: 12, probeByte: 20}), 2)
	w.fire <- time.Time{}
	_ = waitStep(t, clk, "after round 2")

	// Both running agent and engine resolver must now reflect seq 2 together.
	st := r.Status()
	if st.BundleSeq != 2 || st.LastError != "" {
		t.Fatalf("status after seq 2 = %+v, want BundleSeq=2 and empty LastError", st)
	}
	snap := ag.Snapshot()
	if len(snap.Paths) != 2 {
		t.Fatalf("agent paths = %+v, want 2 paths", snap.Paths)
	}
	hops2, ok := dp.activeHops("entry-1/reality")
	if !ok || !bytes.Contains(hops2[0], []byte("198.51.100.11")) {
		t.Fatalf("rebuilt entry-1 hops = %s (ok=%v), want 198.51.100.11", hops2, ok)
	}
	hopsExtra, ok := dp.activeHops("entry-2/reality")
	if !ok || !bytes.Contains(hopsExtra[0], []byte("198.51.100.12")) {
		t.Fatalf("added entry-2 hops = %s (ok=%v), want 198.51.100.12", hopsExtra, ok)
	}
	if got := dp.activeProbeTarget("entry-1/reality"); got != "192.0.2.20:18480" {
		t.Fatalf("updated probe target = %q, want 192.0.2.20:18480", got)
	}
	// Direct call to engine's HopResolver also sees the updated config.
	resolved, err := gotEngCfg.Resolver(path.PathSpec{ID: "entry-1/reality"})
	if err != nil || !bytes.Contains(resolved[0], []byte("198.51.100.11")) {
		t.Fatalf("engCfg.Resolver(entry-1/reality) = %s, %v; want 198.51.100.11", resolved, err)
	}
}

// TestBackgroundUpdateUsesControlProxyFallback verifies that when direct
// authority dials fail, the background updater falls back to the engine's
// loopback control proxy using the generated credentials.
func TestBackgroundUpdateUsesControlProxyFallback(t *testing.T) {
	f := newBundleFixture(t)
	stateDir := filepath.Join(t.TempDir(), "state")
	devPub, err := enroll.GenerateKey(stateDir, false)
	if err != nil {
		t.Fatal(err)
	}
	_, tok := f.token(t)
	_, auth, setBundle := startTestAuthority(t, f, tok, devPub)
	setBundle(f.makeBundle(t, devPub, bundleBuildOpts{seq: 1, entryByte: 10}), 1)

	inv := &enroll.Invite{
		Version:     enroll.InviteVersion,
		NetworkID:   hex.EncodeToString(f.netID[:]),
		DeviceID:    hex.EncodeToString(f.deviceID),
		BundleToken: tok,
		Authorities: []enroll.Authority{auth},
	}
	if _, err := enroll.NewManager(stateDir).Enroll(context.Background(), inv, false); err != nil {
		t.Fatalf("Enroll: %v", err)
	}

	clk := newStepClock()
	var dp *resolvingDataplane
	var proxyHits func() int

	r := NewRunner()
	r.updaterClock = clk
	r.updateJitter = -1
	r.newManager = func(sd string) *enroll.Manager {
		m := enroll.NewManager(sd)
		m.Client.DialContext = func(context.Context, string, string) (net.Conn, error) {
			return nil, errors.New("direct channel blocked")
		}
		return m
	}
	r.newRuntime = func(engCfg engine.Config, cfg *pathconf.File) (runtimeHandle, statusSource, error) {
		if engCfg.Control == nil {
			return nil, nil, errors.New("missing ControlConfig")
		}
		proxyAddr, hits := startTestConnectProxy(t, engCfg.Control.Username, engCfg.Control.Password)
		proxyHits = hits
		ag := agent.New(agent.Config{}, cfg.Candidates())
		dp = newResolvingDataplane(engCfg.Resolver, engCfg.ProbeTargetFor)
		return &agentTestRuntime{agent: ag, dp: dp, controlAddr: proxyAddr}, ag, nil
	}

	if err := r.Start(&Config{TunFD: 12, StateDir: stateDir, UpdateIntervalSeconds: 60}, &fakeProtector{}); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer func() { _ = r.Stop() }()

	setBundle(f.makeBundle(t, devPub, bundleBuildOpts{seq: 2, entryByte: 15}), 2)
	w := waitStep(t, clk, "fallback round")
	w.fire <- time.Time{}
	_ = waitStep(t, clk, "after fallback round")

	if proxyHits() == 0 {
		t.Fatal("control proxy was not used for fallback update")
	}
	if st := r.Status(); st.BundleSeq != 2 {
		t.Fatalf("BundleSeq = %d, want 2", st.BundleSeq)
	}
	hops, ok := dp.activeHops("entry-1/reality")
	if !ok || !bytes.Contains(hops[0], []byte("198.51.100.15")) {
		t.Fatalf("hops after fallback update = %s (ok=%v), want 198.51.100.15", hops, ok)
	}
}

// TestBundleUpdateRejectsBadSignatureAndOlderSequence verifies that bundles
// with an invalid signature or an older sequence number are rejected across
// both authority refreshes and direct ApplyBundle calls, leaving the running
// agent and engine resolver unchanged.
func TestBundleUpdateRejectsBadSignatureAndOlderSequence(t *testing.T) {
	f := newBundleFixture(t)
	stateDir := filepath.Join(t.TempDir(), "state")
	devPub, err := enroll.GenerateKey(stateDir, false)
	if err != nil {
		t.Fatal(err)
	}
	_, tok := f.token(t)
	_, auth, setBundle := startTestAuthority(t, f, tok, devPub)

	// Enroll directly at seq 2 so seq 1 is strictly older.
	b1Older := f.makeBundle(t, devPub, bundleBuildOpts{seq: 1, entryByte: 10})
	b2Current := f.makeBundle(t, devPub, bundleBuildOpts{seq: 2, entryByte: 20})
	b3BadSig := f.makeBundle(t, devPub, bundleBuildOpts{seq: 3, entryByte: 30, corruptSig: true})
	b3Valid := f.makeBundle(t, devPub, bundleBuildOpts{seq: 3, entryByte: 31})

	setBundle(b2Current, 2)
	inv := &enroll.Invite{
		Version:     enroll.InviteVersion,
		NetworkID:   hex.EncodeToString(f.netID[:]),
		DeviceID:    hex.EncodeToString(f.deviceID),
		BundleToken: tok,
		Authorities: []enroll.Authority{auth},
	}
	if _, err := enroll.NewManager(stateDir).Enroll(context.Background(), inv, false); err != nil {
		t.Fatalf("Enroll: %v", err)
	}

	var dp *resolvingDataplane
	var gotEngCfg engine.Config
	r := NewRunner()
	r.newRuntime = func(engCfg engine.Config, cfg *pathconf.File) (runtimeHandle, statusSource, error) {
		gotEngCfg = engCfg
		ag := agent.New(agent.Config{}, cfg.Candidates())
		dp = newResolvingDataplane(engCfg.Resolver, engCfg.ProbeTargetFor)
		return &agentTestRuntime{agent: ag, dp: dp}, ag, nil
	}

	if err := r.Start(&Config{TunFD: 12, StateDir: stateDir, DisableAutoUpdate: true}, &fakeProtector{}); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer func() { _ = r.Stop() }()

	assertStillSeq2 := func(step string) {
		t.Helper()
		if st := r.Status(); st.BundleSeq != 2 {
			t.Fatalf("%s: BundleSeq = %d, want 2", step, st.BundleSeq)
		}
		hops, ok := dp.activeHops("entry-1/reality")
		if !ok || !bytes.Contains(hops[0], []byte("198.51.100.20")) {
			t.Fatalf("%s: dataplane hops = %s (ok=%v), want 198.51.100.20", step, hops, ok)
		}
		resolved, err := gotEngCfg.Resolver(path.PathSpec{ID: "entry-1/reality"})
		if err != nil || !bytes.Contains(resolved[0], []byte("198.51.100.20")) {
			t.Fatalf("%s: resolver hops = %s (%v), want 198.51.100.20", step, resolved, err)
		}
	}

	// 1. Authority serves corrupted-signature seq 3.
	setBundle(b3BadSig, 3)
	if err := r.RefreshBundle(); err == nil {
		t.Fatal("RefreshBundle accepted bundle with corrupted signature")
	}
	assertStillSeq2("authority bad signature")

	// 2. Authority serves valid signed older seq 1.
	setBundle(b1Older, 1)
	if err := r.RefreshBundle(); err == nil {
		t.Fatal("RefreshBundle accepted bundle with older sequence")
	}
	assertStillSeq2("authority older seq")

	// 3. ApplyBundle with corrupted signature.
	if err := r.ApplyBundle(b3BadSig); err == nil {
		t.Fatal("ApplyBundle accepted bundle with corrupted signature")
	}
	assertStillSeq2("ApplyBundle bad signature")

	// 4. ApplyBundle with older sequence.
	if err := r.ApplyBundle(b1Older); err == nil {
		t.Fatal("ApplyBundle accepted bundle with older sequence")
	}
	assertStillSeq2("ApplyBundle older seq")

	// 5. Defense-in-depth: bundleApplier directly rejects an older seq even if
	// handed a pre-verified ActiveBundle.
	if err := r.applier.apply(context.Background(), &enroll.ActiveBundle{
		Verified: &bundle.Verified{Bundle: &bundle.NetworkBundle{Seq: 1}},
	}); err == nil {
		t.Fatal("bundleApplier.apply accepted seq older than appliedSeq")
	}
	assertStillSeq2("applier direct older seq")

	// 6. ApplyBundle with valid newer seq 3 succeeds and updates both agent and resolver.
	if err := r.ApplyBundle(b3Valid); err != nil {
		t.Fatalf("ApplyBundle(seq 3): %v", err)
	}
	if st := r.Status(); st.BundleSeq != 3 || st.LastError != "" {
		t.Fatalf("status after valid seq 3 = %+v, want BundleSeq=3", st)
	}
	hops, ok := dp.activeHops("entry-1/reality")
	if !ok || !bytes.Contains(hops[0], []byte("198.51.100.31")) {
		t.Fatalf("dataplane hops after seq 3 = %s (ok=%v), want 198.51.100.31", hops, ok)
	}
	resolved, err := gotEngCfg.Resolver(path.PathSpec{ID: "entry-1/reality"})
	if err != nil || !bytes.Contains(resolved[0], []byte("198.51.100.31")) {
		t.Fatalf("resolver hops after seq 3 = %s (%v), want 198.51.100.31", resolved, err)
	}
}

// TestBundleApplyFailureRollsBackAndRetries verifies that when SetPaths fails
// while applying a refreshed bundle, both the engine's resolver and the running
// agent roll back cleanly to the previous bundle, LastError is surfaced, and a
// subsequent round retries applying the newer bundle once the failure clears.
func TestBundleApplyFailureRollsBackAndRetries(t *testing.T) {
	f := newBundleFixture(t)
	stateDir := filepath.Join(t.TempDir(), "state")
	devPub, err := enroll.GenerateKey(stateDir, false)
	if err != nil {
		t.Fatal(err)
	}
	_, tok := f.token(t)
	_, auth, setBundle := startTestAuthority(t, f, tok, devPub)
	setBundle(f.makeBundle(t, devPub, bundleBuildOpts{seq: 1, entryByte: 10}), 1)

	inv := &enroll.Invite{
		Version:     enroll.InviteVersion,
		NetworkID:   hex.EncodeToString(f.netID[:]),
		DeviceID:    hex.EncodeToString(f.deviceID),
		BundleToken: tok,
		Authorities: []enroll.Authority{auth},
	}
	if _, err := enroll.NewManager(stateDir).Enroll(context.Background(), inv, false); err != nil {
		t.Fatalf("Enroll: %v", err)
	}

	clk := newStepClock()
	var dp *resolvingDataplane
	var gotEngCfg engine.Config
	var failSeq2 atomicBool

	r := NewRunner()
	r.updaterClock = clk
	r.updateJitter = -1
	r.newRuntime = func(engCfg engine.Config, cfg *pathconf.File) (runtimeHandle, statusSource, error) {
		gotEngCfg = engCfg
		ag := agent.New(agent.Config{}, cfg.Candidates())
		dp = newResolvingDataplane(engCfg.Resolver, engCfg.ProbeTargetFor)
		dp.failBuild = func(_ path.PathID, hops []json.RawMessage) error {
			if failSeq2.get() && len(hops) > 0 && bytes.Contains(hops[0], []byte("198.51.100.11")) {
				return errors.New("engine: hop build failed")
			}
			return nil
		}
		return &agentTestRuntime{agent: ag, dp: dp}, ag, nil
	}

	if err := r.Start(&Config{TunFD: 12, StateDir: stateDir, UpdateIntervalSeconds: 60}, &fakeProtector{}); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer func() { _ = r.Stop() }()

	// Fail build when seq 2 is applied.
	failSeq2.set(true)
	setBundle(f.makeBundle(t, devPub, bundleBuildOpts{seq: 2, entryByte: 11}), 2)

	w := waitStep(t, clk, "failing apply round")
	w.fire <- time.Time{}
	w = waitStep(t, clk, "retry round after failure")

	// Backoff must kick in after a failing apply.
	if w.d != enroll.DefaultUpdateBackoff {
		t.Fatalf("wait after failing apply = %v, want %v", w.d, enroll.DefaultUpdateBackoff)
	}
	// Both engine resolver and running agent must have rolled back to seq 1.
	st := r.Status()
	if st.BundleSeq != 1 {
		t.Fatalf("BundleSeq after failing apply = %d, want 1", st.BundleSeq)
	}
	if !strings.Contains(st.LastError, "hop build failed") {
		t.Fatalf("LastError = %q, want hop build failed", st.LastError)
	}
	hops, ok := dp.activeHops("entry-1/reality")
	if !ok || !bytes.Contains(hops[0], []byte("198.51.100.10")) {
		t.Fatalf("dataplane not rolled back: hops=%s ok=%v", hops, ok)
	}
	resolved, err := gotEngCfg.Resolver(path.PathSpec{ID: "entry-1/reality"})
	if err != nil || !bytes.Contains(resolved[0], []byte("198.51.100.10")) {
		t.Fatalf("resolver not rolled back: %s, %v", resolved, err)
	}

	// Clear the failure; next round retries applying seq 2 from disk and clears LastError.
	failSeq2.set(false)
	w.fire <- time.Time{}
	_ = waitStep(t, clk, "after successful retry")

	st = r.Status()
	if st.BundleSeq != 2 || st.LastError != "" {
		t.Fatalf("status after retry = %+v, want BundleSeq=2 and cleared LastError", st)
	}
	hops, ok = dp.activeHops("entry-1/reality")
	if !ok || !bytes.Contains(hops[0], []byte("198.51.100.11")) {
		t.Fatalf("dataplane hops after retry = %s (ok=%v), want 198.51.100.11", hops, ok)
	}
	resolved, err = gotEngCfg.Resolver(path.PathSpec{ID: "entry-1/reality"})
	if err != nil || !bytes.Contains(resolved[0], []byte("198.51.100.11")) {
		t.Fatalf("resolver hops after retry = %s (%v), want 198.51.100.11", resolved, err)
	}
}

// TestBundleApplyRevokedDeviceFailsClosed verifies that a signed bundle with
// no credentials for this device closes every path (fail-closed) in both the
// running agent and the engine resolver.
func TestBundleApplyRevokedDeviceFailsClosed(t *testing.T) {
	f := newBundleFixture(t)
	stateDir := filepath.Join(t.TempDir(), "state")
	devPub, err := enroll.GenerateKey(stateDir, false)
	if err != nil {
		t.Fatal(err)
	}
	_, tok := f.token(t)
	_, auth, setBundle := startTestAuthority(t, f, tok, devPub)
	setBundle(f.makeBundle(t, devPub, bundleBuildOpts{seq: 1, entryByte: 10}), 1)

	inv := &enroll.Invite{
		Version:     enroll.InviteVersion,
		NetworkID:   hex.EncodeToString(f.netID[:]),
		DeviceID:    hex.EncodeToString(f.deviceID),
		BundleToken: tok,
		Authorities: []enroll.Authority{auth},
	}
	if _, err := enroll.NewManager(stateDir).Enroll(context.Background(), inv, false); err != nil {
		t.Fatalf("Enroll: %v", err)
	}

	var dp *resolvingDataplane
	var ag *agent.Agent
	var gotEngCfg engine.Config
	r := NewRunner()
	r.newRuntime = func(engCfg engine.Config, cfg *pathconf.File) (runtimeHandle, statusSource, error) {
		gotEngCfg = engCfg
		ag = agent.New(agent.Config{}, cfg.Candidates())
		dp = newResolvingDataplane(engCfg.Resolver, engCfg.ProbeTargetFor)
		return &agentTestRuntime{agent: ag, dp: dp}, ag, nil
	}

	if err := r.Start(&Config{TunFD: 12, StateDir: stateDir, DisableAutoUpdate: true}, &fakeProtector{}); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer func() { _ = r.Stop() }()

	// Publish signed revocation bundle (no device credentials).
	setBundle(f.makeBundle(t, devPub, bundleBuildOpts{seq: 2, entryByte: 10, noCreds: true}), 2)
	if err := r.RefreshBundle(); err != nil {
		t.Fatalf("RefreshBundle on revoked bundle: %v", err)
	}

	if dp.activeCount() != 0 {
		t.Fatalf("active paths after revocation = %d, want 0", dp.activeCount())
	}
	dec := ag.Decider().Route(path.ConnMeta{Network: path.NetTCP, Destination: "example.com"})
	if !dec.Reject {
		t.Fatalf("Decider.Route after revocation = %+v, want Reject=true", dec)
	}
	if _, err := gotEngCfg.Resolver(path.PathSpec{ID: "entry-1/reality"}); err == nil {
		t.Fatal("engine Resolver still resolved revoked path")
	}
	st := r.Status()
	if st.BundleSeq != 2 || st.State != stateNoPath || !strings.Contains(st.LastError, "grants this device no entry") {
		t.Fatalf("status after revocation = %+v", st)
	}
}

// TestBundleApplierCompileErrorAndInnerDiff checks that non-revocation compile
// errors leave the running configuration untouched and that diffPaths detects
// changes in Inner gateway hops.
func TestBundleApplierCompileErrorAndInnerDiff(t *testing.T) {
	prev := &pathconf.File{
		Version: pathconf.Version,
		Paths: []pathconf.Entry{
			{
				ID:        "gw-1",
				Entry:     "entry-1",
				Exit:      "exit-1",
				Transport: "trojan",
				Outbound:  json.RawMessage(`{"type":"trojan","server":"198.51.100.1","server_port":443}`),
				Inner:     json.RawMessage(`{"type":"socks","server":"192.0.2.1","server_port":1080}`),
			},
		},
	}
	nextInner := &pathconf.File{
		Version: pathconf.Version,
		Paths: []pathconf.Entry{
			{
				ID:        "gw-1",
				Entry:     "entry-1",
				Exit:      "exit-1",
				Transport: "trojan",
				Outbound:  json.RawMessage(`{"type":"trojan","server":"198.51.100.1","server_port":443}`),
				Inner:     json.RawMessage(`{"type":"socks","server":"192.0.2.2","server_port":1080}`),
			},
		},
	}
	rebuild, added, removed := diffPaths(prev, nextInner)
	if len(rebuild) != 1 || rebuild[0] != "gw-1" || added != 0 || removed != 0 {
		t.Fatalf("diffPaths(inner change) = rebuild=%v added=%d removed=%d", rebuild, added, removed)
	}

	live := newLiveConfig(prev)
	var setCalls int
	var gotErr error
	ap := &bundleApplier{
		live: live,
		setter: funcSetter(func(context.Context, []path.Candidate, []path.PathID) error {
			setCalls++
			return nil
		}),
		appliedSeq: 1,
		compile: func(*enroll.ActiveBundle) (*pathconf.File, error) {
			return nil, errors.New("unsupported transport")
		},
		onError: func(err error) { gotErr = err },
	}
	err := ap.apply(context.Background(), &enroll.ActiveBundle{
		Verified: &bundle.Verified{Bundle: &bundle.NetworkBundle{Seq: 2}},
	})
	if err == nil || gotErr == nil {
		t.Fatalf("expected compile error, got err=%v onError=%v", err, gotErr)
	}
	if setCalls != 0 {
		t.Fatalf("SetPaths called %d times on compile error, want 0", setCalls)
	}
	if live.cur.Load() != prev || ap.applied() != 1 {
		t.Fatalf("compile error mutated live config or appliedSeq (%d)", ap.applied())
	}
}

// TestUpdaterConfigValidationAndManualAPIs covers config validation, stopped
// and PathsFile guards, DisableAutoUpdate, and concurrent Stop/Status safety.
func TestUpdaterConfigValidationAndManualAPIs(t *testing.T) {
	r := NewRunner()
	if err := r.ApplyBundle([]byte{1, 2, 3}); err == nil {
		t.Fatal("ApplyBundle succeeded while stopped")
	}
	if err := r.ApplyBundle(nil); err == nil {
		t.Fatal("ApplyBundle(nil) succeeded")
	}
	if err := r.RefreshBundle(); err == nil {
		t.Fatal("RefreshBundle succeeded while stopped")
	}

	stateDir := t.TempDir()
	for _, bad := range []int64{-1, math.MaxInt64} {
		err := r.Start(&Config{TunFD: 5, StateDir: stateDir, UpdateIntervalSeconds: bad}, &fakeProtector{})
		if err == nil {
			t.Fatalf("expected validation error for UpdateIntervalSeconds=%d", bad)
		}
	}

	// Legacy PathsFile mode disables ApplyBundle and RefreshBundle.
	pathsFile := filepath.Join(t.TempDir(), "paths.json")
	raw, err := json.Marshal(testPathFile())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(pathsFile, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	r.newRuntime = func(engine.Config, *pathconf.File) (runtimeHandle, statusSource, error) {
		return &fakeRuntime{}, &fakeStatus{}, nil
	}
	if err := r.Start(&Config{TunFD: 5, StateDir: stateDir, PathsFile: pathsFile}, &fakeProtector{}); err != nil {
		t.Fatalf("Start(PathsFile): %v", err)
	}
	if err := r.ApplyBundle([]byte{1}); err == nil {
		t.Fatal("ApplyBundle succeeded in PathsFile mode")
	}
	if err := r.RefreshBundle(); err == nil {
		t.Fatal("RefreshBundle succeeded in PathsFile mode")
	}
	if err := r.Stop(); err != nil {
		t.Fatalf("Stop: %v", err)
	}

	// DisableAutoUpdate does not poll on stepClock while RefreshBundle still works.
	f := newBundleFixture(t)
	enrolledDir := filepath.Join(t.TempDir(), "enrolled")
	devPub, err := enroll.GenerateKey(enrolledDir, false)
	if err != nil {
		t.Fatal(err)
	}
	_, tok := f.token(t)
	_, auth, setBundle := startTestAuthority(t, f, tok, devPub)
	setBundle(f.makeBundle(t, devPub, bundleBuildOpts{seq: 1, entryByte: 10}), 1)
	if _, err := enroll.NewManager(enrolledDir).Enroll(context.Background(), &enroll.Invite{
		Version:     enroll.InviteVersion,
		NetworkID:   hex.EncodeToString(f.netID[:]),
		DeviceID:    hex.EncodeToString(f.deviceID),
		BundleToken: tok,
		Authorities: []enroll.Authority{auth},
	}, false); err != nil {
		t.Fatal(err)
	}

	clk := newStepClock()
	r2 := NewRunner()
	r2.updaterClock = clk
	var dp *resolvingDataplane
	r2.newRuntime = func(engCfg engine.Config, cfg *pathconf.File) (runtimeHandle, statusSource, error) {
		ag := agent.New(agent.Config{}, cfg.Candidates())
		dp = newResolvingDataplane(engCfg.Resolver, engCfg.ProbeTargetFor)
		return &agentTestRuntime{agent: ag, dp: dp}, ag, nil
	}
	if err := r2.Start(&Config{TunFD: 5, StateDir: enrolledDir, DisableAutoUpdate: true}, &fakeProtector{}); err != nil {
		t.Fatalf("Start(DisableAutoUpdate): %v", err)
	}
	select {
	case <-clk.asked:
		t.Fatal("background updater polled despite DisableAutoUpdate=true")
	case <-time.After(20 * time.Millisecond):
	}
	setBundle(f.makeBundle(t, devPub, bundleBuildOpts{seq: 2, entryByte: 19}), 2)
	if err := r2.RefreshBundle(); err != nil {
		t.Fatalf("RefreshBundle with DisableAutoUpdate: %v", err)
	}
	if st := r2.Status(); st.BundleSeq != 2 {
		t.Fatalf("BundleSeq = %d, want 2", st.BundleSeq)
	}
	hops, ok := dp.activeHops("entry-1/reality")
	if !ok || !bytes.Contains(hops[0], []byte("198.51.100.19")) {
		t.Fatalf("hops = %s (ok=%v), want 198.51.100.19", hops, ok)
	}
	if err := r2.Stop(); err != nil {
		t.Fatalf("Stop: %v", err)
	}
}

// TestBundleUpdateConcurrentReadsAndStop exercises concurrent Status(),
// engine Resolver calls, ApplyBundle, and Stop under the race detector.
func TestBundleUpdateConcurrentReadsAndStop(t *testing.T) {
	f := newBundleFixture(t)
	stateDir := filepath.Join(t.TempDir(), "state")
	devPub, err := enroll.GenerateKey(stateDir, false)
	if err != nil {
		t.Fatal(err)
	}
	_, tok := f.token(t)
	_, auth, setBundle := startTestAuthority(t, f, tok, devPub)
	setBundle(f.makeBundle(t, devPub, bundleBuildOpts{seq: 1, entryByte: 10}), 1)
	if _, err := enroll.NewManager(stateDir).Enroll(context.Background(), &enroll.Invite{
		Version:     enroll.InviteVersion,
		NetworkID:   hex.EncodeToString(f.netID[:]),
		DeviceID:    hex.EncodeToString(f.deviceID),
		BundleToken: tok,
		Authorities: []enroll.Authority{auth},
	}, false); err != nil {
		t.Fatal(err)
	}

	var gotEngCfg engine.Config
	r := NewRunner()
	r.newRuntime = func(engCfg engine.Config, cfg *pathconf.File) (runtimeHandle, statusSource, error) {
		gotEngCfg = engCfg
		ag := agent.New(agent.Config{}, cfg.Candidates())
		dp := newResolvingDataplane(engCfg.Resolver, engCfg.ProbeTargetFor)
		return &agentTestRuntime{agent: ag, dp: dp}, ag, nil
	}

	if err := r.Start(&Config{TunFD: 5, StateDir: stateDir, DisableAutoUpdate: true}, &fakeProtector{}); err != nil {
		t.Fatalf("Start: %v", err)
	}

	stopReads := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-stopReads:
				return
			default:
				_ = r.Status()
			}
		}
	}()
	go func() {
		defer wg.Done()
		for {
			select {
			case <-stopReads:
				return
			default:
				_, _ = gotEngCfg.Resolver(path.PathSpec{ID: "entry-1/reality"})
				_ = gotEngCfg.ProbeTargetFor("entry-1/reality")
			}
		}
	}()

	for seq := uint64(2); seq <= 4; seq++ {
		raw := f.makeBundle(t, devPub, bundleBuildOpts{seq: seq, entryByte: byte(10 + seq)})
		if err := r.ApplyBundle(raw); err != nil {
			close(stopReads)
			wg.Wait()
			_ = r.Stop()
			t.Fatalf("ApplyBundle(seq %d): %v", seq, err)
		}
	}

	close(stopReads)
	wg.Wait()
	if err := r.Stop(); err != nil {
		t.Fatalf("Stop: %v", err)
	}
}

type funcSetter func(ctx context.Context, cands []path.Candidate, rebuild []path.PathID) error

func (f funcSetter) SetPaths(ctx context.Context, cands []path.Candidate, rebuild []path.PathID) error {
	return f(ctx, cands, rebuild)
}

type atomicBool struct {
	mu sync.Mutex
	v  bool
}

func (b *atomicBool) set(v bool) {
	b.mu.Lock()
	b.v = v
	b.mu.Unlock()
}

func (b *atomicBool) get() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.v
}

// orderedStopRuntime tracks SetPaths and Shutdown ordering under a mutex so
// tests can deterministically assert that SetPaths never overlaps or follows
// Shutdown, even when SetPaths ignores its context.
type orderedStopRuntime struct {
	mu                      sync.Mutex
	inSetPaths              int
	setPathsCalls           int
	setPathsAfterShutdown   int
	shutdownWhileInSetPaths bool
	shutdownCalls           int
	shutdownCalled          bool
	shutdownDone            chan struct{}
	onSetPaths              func(call int) error
	onShutdown              func() error
}

func newOrderedStopRuntime(onSetPaths func(call int) error) *orderedStopRuntime {
	return &orderedStopRuntime{
		shutdownDone: make(chan struct{}),
		onSetPaths:   onSetPaths,
	}
}

func (rt *orderedStopRuntime) Start() error        { return nil }
func (rt *orderedStopRuntime) Dropped() uint64     { return 0 }
func (rt *orderedStopRuntime) ControlAddr() string { return "" }

func (rt *orderedStopRuntime) SetPaths(_ context.Context, _ []path.Candidate, _ []path.PathID) error {
	rt.mu.Lock()
	rt.setPathsCalls++
	call := rt.setPathsCalls
	if rt.shutdownCalled {
		rt.setPathsAfterShutdown++
	}
	rt.inSetPaths++
	rt.mu.Unlock()

	var err error
	if rt.onSetPaths != nil {
		err = rt.onSetPaths(call)
	}

	rt.mu.Lock()
	rt.inSetPaths--
	rt.mu.Unlock()
	return err
}

func (rt *orderedStopRuntime) Shutdown() error {
	rt.mu.Lock()
	if rt.inSetPaths > 0 {
		rt.shutdownWhileInSetPaths = true
	}
	rt.shutdownCalls++
	first := !rt.shutdownCalled
	rt.shutdownCalled = true
	onShutdown := rt.onShutdown
	rt.mu.Unlock()
	var err error
	if onShutdown != nil {
		err = onShutdown()
	}
	if first {
		close(rt.shutdownDone)
	}
	return err
}

func (rt *orderedStopRuntime) shutdownCount() int {
	rt.mu.Lock()
	defer rt.mu.Unlock()
	return rt.shutdownCalls
}

func (rt *orderedStopRuntime) stats() (calls, afterShutdown int, shutdownCalled, overlap bool) {
	rt.mu.Lock()
	defer rt.mu.Unlock()
	return rt.setPathsCalls, rt.setPathsAfterShutdown, rt.shutdownCalled, rt.shutdownWhileInSetPaths
}

// TestStopBlocksLateApplyAfterUpdateGoroutineTimeout verifies that even when
// an update goroutine is stuck past stopTimeout and Stop returns without
// waiting forever, closing the applier under its lock before Shutdown makes
// any subsequent apply/SetPaths against the stopped runtime impossible.
func TestStopBlocksLateApplyAfterUpdateGoroutineTimeout(t *testing.T) {
	f := newBundleFixture(t)
	stateDir := filepath.Join(t.TempDir(), "state")
	devPub, err := enroll.GenerateKey(stateDir, false)
	if err != nil {
		t.Fatal(err)
	}
	_, tok := f.token(t)
	_, auth, setBundle := startTestAuthority(t, f, tok, devPub)
	setBundle(f.makeBundle(t, devPub, bundleBuildOpts{seq: 1, entryByte: 10}), 1)

	if _, err := enroll.NewManager(stateDir).Enroll(context.Background(), &enroll.Invite{
		Version:     enroll.InviteVersion,
		NetworkID:   hex.EncodeToString(f.netID[:]),
		DeviceID:    hex.EncodeToString(f.deviceID),
		BundleToken: tok,
		Authorities: []enroll.Authority{auth},
	}, false); err != nil {
		t.Fatalf("Enroll: %v", err)
	}

	setBundle(f.makeBundle(t, devPub, bundleBuildOpts{seq: 2, entryByte: 11}), 2)

	inDial := make(chan struct{})
	releaseDial := make(chan struct{})
	var dialOnce sync.Once

	clk := newStepClock()
	rt := newOrderedStopRuntime(nil)

	r := NewRunner()
	r.updaterClock = clk
	r.updateJitter = -1
	r.stopTimeout = 30 * time.Millisecond
	r.newRuntime = func(engine.Config, *pathconf.File) (runtimeHandle, statusSource, error) {
		return rt, &fakeStatus{}, nil
	}
	r.newManager = func(sd string) *enroll.Manager {
		m := enroll.NewManager(sd)
		m.Client.DialContext = func(_ context.Context, network, addr string) (net.Conn, error) {
			dialOnce.Do(func() { close(inDial) })
			// Deliberately ignore ctx so the updater goroutine stays stuck past
			// stopTimeout, then complete the dial once Stop has returned.
			<-releaseDial
			return (&net.Dialer{Timeout: 5 * time.Second}).Dial(network, addr)
		}
		return m
	}

	if err := r.Start(&Config{TunFD: 12, StateDir: stateDir, UpdateIntervalSeconds: 60}, &fakeProtector{}); err != nil {
		t.Fatalf("Start: %v", err)
	}

	r.mu.Lock()
	applier := r.applier
	wg := r.sessionWG
	r.mu.Unlock()

	w := waitStep(t, clk, "stuck dial round")
	w.fire <- time.Time{}
	waitFor(t, inDial, "updater dial entry")

	stopDone := make(chan error, 1)
	go func() {
		stopDone <- r.Stop()
	}()
	select {
	case err := <-stopDone:
		if err != nil {
			close(releaseDial)
			t.Fatalf("Stop: %v", err)
		}
	case <-time.After(2 * time.Second):
		close(releaseDial)
		t.Fatal("Stop blocked waiting for stuck updater goroutine")
	}

	_, _, shutdownCalled, _ := rt.stats()
	if !shutdownCalled {
		close(releaseDial)
		t.Fatal("Shutdown was not called before Stop returned")
	}

	// Unblock the stuck goroutine so it finishes and attempts any late apply.
	close(releaseDial)
	wgDone := make(chan struct{})
	go func() {
		wg.Wait()
		close(wgDone)
	}()
	waitFor(t, wgDone, "unblocked updater goroutine exit")

	// Even a direct late apply with an uncanceled context must be rejected.
	err = applier.apply(context.Background(), &enroll.ActiveBundle{
		Verified: &bundle.Verified{Bundle: &bundle.NetworkBundle{Seq: 2}},
	})
	if !errors.Is(err, errApplierClosed) {
		t.Fatalf("late apply err = %v, want %v", err, errApplierClosed)
	}

	calls, afterShutdown, _, overlap := rt.stats()
	if calls != 0 || afterShutdown != 0 || overlap {
		t.Fatalf("unexpected SetPaths after Stop: calls=%d afterShutdown=%d overlap=%v", calls, afterShutdown, overlap)
	}
}

// TestStopOrdersShutdownAfterStuckSetPathsWithoutBlockingForever verifies that
// if SetPaths is already running and ignores its context (like Engine.EnsurePaths),
// Stop returns promptly after stopTimeout without shutting down the engine
// concurrently, keeps the runner in stateStopping (rejecting Start until the
// deferred shutdown completes), skips rollback SetPaths, runs Shutdown exactly
// once strictly after SetPaths exits, rejects any subsequent apply, and allows
// restart once late shutdown completes.
func TestStopOrdersShutdownAfterStuckSetPathsWithoutBlockingForever(t *testing.T) {
	f := newBundleFixture(t)
	stateDir := filepath.Join(t.TempDir(), "state")
	devPub, err := enroll.GenerateKey(stateDir, false)
	if err != nil {
		t.Fatal(err)
	}
	_, tok := f.token(t)
	_, auth, setBundle := startTestAuthority(t, f, tok, devPub)
	setBundle(f.makeBundle(t, devPub, bundleBuildOpts{seq: 1, entryByte: 10}), 1)

	if _, err := enroll.NewManager(stateDir).Enroll(context.Background(), &enroll.Invite{
		Version:     enroll.InviteVersion,
		NetworkID:   hex.EncodeToString(f.netID[:]),
		DeviceID:    hex.EncodeToString(f.deviceID),
		BundleToken: tok,
		Authorities: []enroll.Authority{auth},
	}, false); err != nil {
		t.Fatalf("Enroll: %v", err)
	}

	b2 := f.makeBundle(t, devPub, bundleBuildOpts{seq: 2, entryByte: 11})

	inSetPaths := make(chan struct{})
	releaseSetPaths := make(chan struct{})
	rt := newOrderedStopRuntime(func(call int) error {
		if call == 1 {
			close(inSetPaths)
			// Ignore context (matching Engine.EnsurePaths) until released.
			<-releaseSetPaths
			return errors.New("late setpaths failure")
		}
		return nil
	})

	newRuntimeCalls := 0
	r := NewRunner()
	r.stopTimeout = 30 * time.Millisecond
	r.newRuntime = func(engine.Config, *pathconf.File) (runtimeHandle, statusSource, error) {
		newRuntimeCalls++
		if newRuntimeCalls == 1 {
			return rt, &fakeStatus{}, nil
		}
		return newOrderedStopRuntime(nil), &fakeStatus{}, nil
	}

	if err := r.Start(&Config{TunFD: 12, StateDir: stateDir, DisableAutoUpdate: true}, &fakeProtector{}); err != nil {
		t.Fatalf("Start: %v", err)
	}

	r.mu.Lock()
	applier := r.applier
	r.mu.Unlock()

	applyErrCh := make(chan error, 1)
	go func() {
		applyErrCh <- r.ApplyBundle(b2)
	}()
	waitFor(t, inSetPaths, "SetPaths entry")

	stopDone := make(chan error, 1)
	go func() {
		stopDone <- r.Stop()
	}()

	var stopErr error
	select {
	case stopErr = <-stopDone:
	case <-time.After(2 * time.Second):
		close(releaseSetPaths)
		t.Fatal("Stop blocked forever while SetPaths was stuck")
	}
	if !errors.Is(stopErr, errStopTimeout) {
		close(releaseSetPaths)
		t.Fatalf("Stop err = %v, want %v", stopErr, errStopTimeout)
	}
	if st := r.Status(); st.Running || st.State != stateStopping || st.LastError != sanitizeErr(errStopTimeout) {
		close(releaseSetPaths)
		t.Fatalf("status after timed-out Stop = %+v, want stopping with timeout error", st)
	}

	// Start must be rejected while the deferred shutdown is still pending.
	if err := r.Start(&Config{TunFD: 12, StateDir: stateDir, DisableAutoUpdate: true}, &fakeProtector{}); !errors.Is(err, errStopping) {
		close(releaseSetPaths)
		t.Fatalf("Start while stopping err = %v, want %v", err, errStopping)
	}
	if newRuntimeCalls != 1 {
		close(releaseSetPaths)
		t.Fatalf("newRuntime called %d times while stopping, want 1", newRuntimeCalls)
	}

	// A second Stop while still stuck must also return timeout without calling Shutdown.
	if err := r.Stop(); !errors.Is(err, errStopTimeout) {
		close(releaseSetPaths)
		t.Fatalf("second Stop while stopping err = %v, want %v", err, errStopTimeout)
	}

	// Shutdown must not have run while SetPaths is still active.
	_, _, shutdownCalled, overlap := rt.stats()
	if shutdownCalled || overlap {
		close(releaseSetPaths)
		t.Fatalf("Shutdown raced in-flight SetPaths: shutdownCalled=%v overlap=%v", shutdownCalled, overlap)
	}

	r.mu.Lock()
	sf := r.stopping
	r.mu.Unlock()
	if sf == nil {
		close(releaseSetPaths)
		t.Fatal("expected pending stopFlight while in stateStopping")
	}

	// Release the stuck SetPaths; Shutdown must now run strictly after it exits,
	// and switchToLocked must skip rollback SetPaths while stopping.
	close(releaseSetPaths)
	waitFor(t, rt.shutdownDone, "deferred Shutdown after SetPaths")
	waitFor(t, sf.done, "late stop completion")

	if err := <-applyErrCh; !errors.Is(err, errApplierClosed) {
		t.Fatalf("ApplyBundle err = %v, want %v", err, errApplierClosed)
	}

	// Any further late apply must be rejected without touching the runtime.
	err = applier.apply(context.Background(), &enroll.ActiveBundle{
		Verified: &bundle.Verified{Bundle: &bundle.NetworkBundle{Seq: 3}},
	})
	if !errors.Is(err, errApplierClosed) {
		t.Fatalf("late apply err = %v, want %v", err, errApplierClosed)
	}

	calls, afterShutdown, shutdownCalled, overlap := rt.stats()
	if !shutdownCalled || overlap || afterShutdown != 0 || calls != 1 {
		t.Fatalf("unexpected runtime ordering: calls=%d afterShutdown=%d shutdownCalled=%v overlap=%v",
			calls, afterShutdown, shutdownCalled, overlap)
	}
	if got := rt.shutdownCount(); got != 1 {
		t.Fatalf("Shutdown called %d times, want 1", got)
	}
	if st := r.Status(); st.Running || st.State != stateStopped || st.LastError != "" {
		t.Fatalf("status after late shutdown = %+v, want stopped with empty LastError", st)
	}
	assertClosedTelemetrySession(t, stateDir)

	// Once late shutdown completed, restarting on the same TUN fd succeeds.
	if err := r.Start(&Config{TunFD: 12, StateDir: stateDir, DisableAutoUpdate: true}, &fakeProtector{}); err != nil {
		t.Fatalf("Start after late shutdown: %v", err)
	}
	if newRuntimeCalls != 2 {
		t.Fatalf("newRuntimeCalls = %d, want 2", newRuntimeCalls)
	}
	if err := r.Stop(); err != nil {
		t.Fatalf("final Stop: %v", err)
	}
}

// TestStopLateShutdownErrorThenRestart verifies that if the deferred shutdown
// after a timed-out Stop returns an error, the runner transitions from
// stateStopping (where Start is rejected) to stateError (with that error), and
// only then allows a fresh Start.
func TestStopLateShutdownErrorThenRestart(t *testing.T) {
	f := newBundleFixture(t)
	stateDir := filepath.Join(t.TempDir(), "state")
	devPub, err := enroll.GenerateKey(stateDir, false)
	if err != nil {
		t.Fatal(err)
	}
	_, tok := f.token(t)
	_, auth, setBundle := startTestAuthority(t, f, tok, devPub)
	setBundle(f.makeBundle(t, devPub, bundleBuildOpts{seq: 1, entryByte: 10}), 1)

	if _, err := enroll.NewManager(stateDir).Enroll(context.Background(), &enroll.Invite{
		Version:     enroll.InviteVersion,
		NetworkID:   hex.EncodeToString(f.netID[:]),
		DeviceID:    hex.EncodeToString(f.deviceID),
		BundleToken: tok,
		Authorities: []enroll.Authority{auth},
	}, false); err != nil {
		t.Fatalf("Enroll: %v", err)
	}

	b2 := f.makeBundle(t, devPub, bundleBuildOpts{seq: 2, entryByte: 11})

	inSetPaths := make(chan struct{})
	releaseSetPaths := make(chan struct{})
	wantErr := errors.New("shutdown boom")
	rt := newOrderedStopRuntime(func(call int) error {
		if call == 1 {
			close(inSetPaths)
			<-releaseSetPaths
		}
		return nil
	})
	rt.onShutdown = func() error { return wantErr }

	call := 0
	r := NewRunner()
	r.stopTimeout = 30 * time.Millisecond
	r.newRuntime = func(engine.Config, *pathconf.File) (runtimeHandle, statusSource, error) {
		call++
		if call == 1 {
			return rt, &fakeStatus{}, nil
		}
		return newOrderedStopRuntime(nil), &fakeStatus{}, nil
	}

	if err := r.Start(&Config{TunFD: 12, StateDir: stateDir, DisableAutoUpdate: true}, &fakeProtector{}); err != nil {
		t.Fatalf("Start: %v", err)
	}

	applyErrCh := make(chan error, 1)
	go func() {
		applyErrCh <- r.ApplyBundle(b2)
	}()
	waitFor(t, inSetPaths, "SetPaths entry")

	if err := r.Stop(); !errors.Is(err, errStopTimeout) {
		close(releaseSetPaths)
		t.Fatalf("Stop err = %v, want %v", err, errStopTimeout)
	}
	if err := r.Start(&Config{TunFD: 12, StateDir: stateDir, DisableAutoUpdate: true}, &fakeProtector{}); !errors.Is(err, errStopping) {
		close(releaseSetPaths)
		t.Fatalf("Start while stopping err = %v, want %v", err, errStopping)
	}

	r.mu.Lock()
	sf := r.stopping
	r.mu.Unlock()
	if sf == nil {
		close(releaseSetPaths)
		t.Fatal("expected pending stopFlight")
	}

	close(releaseSetPaths)
	waitFor(t, sf.done, "late stop completion")
	if err := <-applyErrCh; err != nil {
		t.Logf("apply that overlapped Stop: %v", err)
	}

	if got := rt.shutdownCount(); got != 1 {
		t.Fatalf("Shutdown called %d times, want 1", got)
	}
	if st := r.Status(); st.Running || st.State != stateError || st.LastError != "shutdown boom" {
		t.Fatalf("status after failed late shutdown = %+v, want error %q", st, wantErr)
	}

	if err := r.Start(&Config{TunFD: 12, StateDir: stateDir, DisableAutoUpdate: true}, &fakeProtector{}); err != nil {
		t.Fatalf("Start after failed late shutdown: %v", err)
	}
	if err := r.Stop(); err != nil {
		t.Fatalf("final Stop: %v", err)
	}
}

// TestStopTimesOutWhileShutdownInFlightCallsShutdownOnce deterministically
// reproduces the boundary where the close goroutine has already won the applier
// lock and entered rt.Shutdown() when Stop's timeout expires. Shutdown must
// run exactly once, the runner must stay in stateStopping (rejecting Start)
// until Shutdown returns, and restart must succeed afterwards.
func TestStopTimesOutWhileShutdownInFlightCallsShutdownOnce(t *testing.T) {
	f := newBundleFixture(t)
	stateDir := filepath.Join(t.TempDir(), "state")
	devPub, err := enroll.GenerateKey(stateDir, false)
	if err != nil {
		t.Fatal(err)
	}
	_, tok := f.token(t)
	_, auth, setBundle := startTestAuthority(t, f, tok, devPub)
	setBundle(f.makeBundle(t, devPub, bundleBuildOpts{seq: 1, entryByte: 10}), 1)

	if _, err := enroll.NewManager(stateDir).Enroll(context.Background(), &enroll.Invite{
		Version:     enroll.InviteVersion,
		NetworkID:   hex.EncodeToString(f.netID[:]),
		DeviceID:    hex.EncodeToString(f.deviceID),
		BundleToken: tok,
		Authorities: []enroll.Authority{auth},
	}, false); err != nil {
		t.Fatalf("Enroll: %v", err)
	}

	b2 := f.makeBundle(t, devPub, bundleBuildOpts{seq: 2, entryByte: 11})

	inSetPaths := make(chan struct{})
	releaseSetPaths := make(chan struct{})
	inShutdown := make(chan struct{})
	releaseShutdown := make(chan struct{})
	var shutdownOnce sync.Once

	rt := newOrderedStopRuntime(func(call int) error {
		if call == 1 {
			close(inSetPaths)
			<-releaseSetPaths
		}
		return nil
	})
	rt.onShutdown = func() error {
		shutdownOnce.Do(func() { close(inShutdown) })
		<-releaseShutdown
		return nil
	}

	newRuntimeCalls := 0
	r := NewRunner()
	r.stopTimeout = 50 * time.Millisecond
	r.newRuntime = func(engine.Config, *pathconf.File) (runtimeHandle, statusSource, error) {
		newRuntimeCalls++
		if newRuntimeCalls == 1 {
			return rt, &fakeStatus{}, nil
		}
		return newOrderedStopRuntime(nil), &fakeStatus{}, nil
	}

	if err := r.Start(&Config{TunFD: 12, StateDir: stateDir, DisableAutoUpdate: true}, &fakeProtector{}); err != nil {
		t.Fatalf("Start: %v", err)
	}

	r.mu.Lock()
	applier := r.applier
	r.mu.Unlock()

	applyErrCh := make(chan error, 1)
	go func() {
		applyErrCh <- r.ApplyBundle(b2)
	}()
	waitFor(t, inSetPaths, "SetPaths entry")

	stopErrCh := make(chan error, 1)
	go func() {
		stopErrCh <- r.Stop()
	}()

	// Wait until Stop has begun closing the applier, then release SetPaths so
	// the close goroutine wins the lock and enters rt.Shutdown() while Stop's
	// timeout timer is still running.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && !applier.closing.Load() {
		time.Sleep(time.Millisecond)
	}
	if !applier.closing.Load() {
		close(releaseSetPaths)
		close(releaseShutdown)
		t.Fatal("Stop did not mark applier closing")
	}
	close(releaseSetPaths)
	waitFor(t, inShutdown, "rt.Shutdown entry")

	// Stop must time out while rt.Shutdown() is still in flight.
	if err := <-stopErrCh; !errors.Is(err, errStopTimeout) {
		close(releaseShutdown)
		t.Fatalf("Stop err = %v, want %v", err, errStopTimeout)
	}
	if st := r.Status(); st.Running || st.State != stateStopping {
		close(releaseShutdown)
		t.Fatalf("status while Shutdown in flight = %+v, want stateStopping", st)
	}
	if err := r.Start(&Config{TunFD: 12, StateDir: stateDir, DisableAutoUpdate: true}, &fakeProtector{}); !errors.Is(err, errStopping) {
		close(releaseShutdown)
		t.Fatalf("Start while Shutdown in flight err = %v, want %v", err, errStopping)
	}
	if newRuntimeCalls != 1 {
		close(releaseShutdown)
		t.Fatalf("newRuntime called %d times while Shutdown in flight, want 1", newRuntimeCalls)
	}

	r.mu.Lock()
	sf := r.stopping
	r.mu.Unlock()
	if sf == nil {
		close(releaseShutdown)
		t.Fatal("expected pending stopFlight while Shutdown in flight")
	}

	close(releaseShutdown)
	waitFor(t, sf.done, "stop completion after Shutdown")
	waitFor(t, rt.shutdownDone, "rt.Shutdown completion")
	if err := <-applyErrCh; !errors.Is(err, errApplierClosed) {
		t.Fatalf("ApplyBundle err = %v, want %v", err, errApplierClosed)
	}
	if got := rt.shutdownCount(); got != 1 {
		t.Fatalf("Shutdown called %d times, want 1", got)
	}
	if st := r.Status(); st.Running || st.State != stateStopped || st.LastError != "" {
		t.Fatalf("status after Shutdown completed = %+v, want stopped", st)
	}

	if err := r.Start(&Config{TunFD: 12, StateDir: stateDir, DisableAutoUpdate: true}, &fakeProtector{}); err != nil {
		t.Fatalf("Start after Shutdown completed: %v", err)
	}
	if err := r.Stop(); err != nil {
		t.Fatalf("final Stop: %v", err)
	}
}

// TestApplierCloseShutdownExactlyOnce checks single-owner shutdown semantics
// across fast path, waited completion, and timeout paths.
func TestApplierCloseShutdownExactlyOnce(t *testing.T) {
	t.Run("fast_path", func(t *testing.T) {
		ap := &bundleApplier{}
		var calls int
		if ok := ap.close(time.Second, func() { calls++ }); !ok {
			t.Fatal("expected close to return true on uncontended lock")
		}
		if calls != 1 || !ap.closed {
			t.Fatalf("calls=%d closed=%v, want 1, true", calls, ap.closed)
		}
	})

	t.Run("timeout_while_locked", func(t *testing.T) {
		ap := &bundleApplier{}
		ap.mu.Lock()
		var mu sync.Mutex
		var calls int
		done := make(chan struct{})
		if ok := ap.close(20*time.Millisecond, func() {
			mu.Lock()
			calls++
			mu.Unlock()
			close(done)
		}); ok {
			ap.mu.Unlock()
			t.Fatal("expected close to time out while ap.mu is held")
		}
		mu.Lock()
		if calls != 0 {
			mu.Unlock()
			ap.mu.Unlock()
			t.Fatalf("shutdown ran before ap.mu was released: calls=%d", calls)
		}
		mu.Unlock()
		ap.mu.Unlock()
		waitFor(t, done, "late shutdown")
		mu.Lock()
		got := calls
		mu.Unlock()
		if got != 1 || !ap.closed {
			t.Fatalf("calls=%d closed=%v, want 1, true", got, ap.closed)
		}
	})

	t.Run("waited_and_completed", func(t *testing.T) {
		ap := &bundleApplier{}
		ap.mu.Lock()
		var mu sync.Mutex
		var calls int
		okCh := make(chan bool, 1)
		go func() {
			okCh <- ap.close(2*time.Second, func() {
				mu.Lock()
				calls++
				mu.Unlock()
			})
		}()
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) && !ap.closing.Load() {
			time.Sleep(time.Millisecond)
		}
		ap.mu.Unlock()
		if ok := <-okCh; !ok {
			t.Fatal("expected close to return true after ap.mu released")
		}
		mu.Lock()
		got := calls
		mu.Unlock()
		if got != 1 || !ap.closed {
			t.Fatalf("calls=%d closed=%v, want 1, true", got, ap.closed)
		}
	})
}

// TestStopWaitsForInFlightSetPathsBeforeShutdown verifies that when an in-flight
// SetPaths finishes within stopTimeout, Stop joins it cleanly before calling
// Shutdown and transitions to stateStopped without error.
func TestStopWaitsForInFlightSetPathsBeforeShutdown(t *testing.T) {
	f := newBundleFixture(t)
	stateDir := filepath.Join(t.TempDir(), "state")
	devPub, err := enroll.GenerateKey(stateDir, false)
	if err != nil {
		t.Fatal(err)
	}
	_, tok := f.token(t)
	_, auth, setBundle := startTestAuthority(t, f, tok, devPub)
	setBundle(f.makeBundle(t, devPub, bundleBuildOpts{seq: 1, entryByte: 10}), 1)

	if _, err := enroll.NewManager(stateDir).Enroll(context.Background(), &enroll.Invite{
		Version:     enroll.InviteVersion,
		NetworkID:   hex.EncodeToString(f.netID[:]),
		DeviceID:    hex.EncodeToString(f.deviceID),
		BundleToken: tok,
		Authorities: []enroll.Authority{auth},
	}, false); err != nil {
		t.Fatalf("Enroll: %v", err)
	}

	b2 := f.makeBundle(t, devPub, bundleBuildOpts{seq: 2, entryByte: 11})

	inSetPaths := make(chan struct{})
	releaseSetPaths := make(chan struct{})
	rt := newOrderedStopRuntime(func(call int) error {
		if call == 1 {
			close(inSetPaths)
			<-releaseSetPaths
		}
		return nil
	})

	r := NewRunner()
	r.stopTimeout = 5 * time.Second
	r.newRuntime = func(engine.Config, *pathconf.File) (runtimeHandle, statusSource, error) {
		return rt, &fakeStatus{}, nil
	}

	if err := r.Start(&Config{TunFD: 12, StateDir: stateDir, DisableAutoUpdate: true}, &fakeProtector{}); err != nil {
		t.Fatalf("Start: %v", err)
	}

	applyErrCh := make(chan error, 1)
	go func() {
		applyErrCh <- r.ApplyBundle(b2)
	}()
	waitFor(t, inSetPaths, "SetPaths entry")

	stopErrCh := make(chan error, 1)
	go func() {
		stopErrCh <- r.Stop()
	}()

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if r.Status().State == stateStopping {
			break
		}
		time.Sleep(time.Millisecond)
	}
	if got := r.Status().State; got != stateStopping {
		close(releaseSetPaths)
		t.Fatalf("status while waiting for SetPaths = %q, want %q", got, stateStopping)
	}

	_, _, shutdownCalled, _ := rt.stats()
	if shutdownCalled {
		close(releaseSetPaths)
		t.Fatal("Shutdown ran while SetPaths was still in flight")
	}

	close(releaseSetPaths)

	if err := <-stopErrCh; err != nil {
		t.Fatalf("Stop: %v", err)
	}
	if err := <-applyErrCh; !errors.Is(err, errApplierClosed) {
		t.Fatalf("ApplyBundle err = %v, want %v", err, errApplierClosed)
	}
	calls, afterShutdown, shutdownCalled, overlap := rt.stats()
	if !shutdownCalled || overlap || afterShutdown != 0 || calls != 1 {
		t.Fatalf("unexpected runtime ordering: calls=%d afterShutdown=%d shutdownCalled=%v overlap=%v",
			calls, afterShutdown, shutdownCalled, overlap)
	}
	if got := rt.shutdownCount(); got != 1 {
		t.Fatalf("Shutdown called %d times, want 1", got)
	}
	if st := r.Status(); st.Running || st.State != stateStopped {
		t.Fatalf("status after Stop = %+v, want stopped", st)
	}
}

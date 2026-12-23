package enroll

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"os"
	"path/filepath"
	"slices"
	"time"

	"meshvpn.local/core/bundle"
	"meshvpn.local/core/chain"
	"meshvpn.local/core/crypto"
	"meshvpn.local/core/hlc"
)

const (
	// StateFileName stores enrollment configuration, authority pins, bundle
	// token, and active bundle anti-rollback metadata (mode 0600).
	StateFileName = "state.json"

	// LockFileName is the lock file that serializes bundle installs
	// between processes sharing the state directory (a running `meshvpn
	// up` / `run` and `meshvpn bundle update`).
	LockFileName = "state.lock"

	// BundleFileName stores the canonical CBOR bytes of the last verified
	// active NetworkBundle (mode 0600).
	BundleFileName = "bundle.cbor"

	stateFileVersion = 1
)

// Upper bounds for files read back from the state directory or from the
// invite argument. Each file is attacker-influenced only through what a
// caller hands us, but a hostile or corrupted file must not make the client
// allocate without limit. maxBundleFileBytes matches
// csync.MaxGetBundleResponseBytes, the largest bundle the protocol allows.
const (
	maxStateFileBytes  = 8 << 20
	maxBundleFileBytes = 8 << 20
	maxKeyFileBytes    = 64 << 10
	maxInviteFileBytes = 64 << 10
	maxTunnelFileBytes = 64 << 10
)

// readFileBounded reads path, failing with a wrapped error when the file is
// larger than limit bytes. A missing file keeps its os.ErrNotExist error.
func readFileBounded(path string, limit int64) ([]byte, error) {
	f, err := os.Open(path) //nolint:gosec // paths are controlled by the caller
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	b, err := readBounded(f, limit)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", filepath.Base(path), err)
	}
	return b, nil
}

// ErrNotEnrolled is returned when an operation requires prior enrollment.
var ErrNotEnrolled = errors.New("enroll: client is not enrolled")

// ErrNoActiveBundle is returned when no verified active bundle is installed.
var ErrNoActiveBundle = errors.New("enroll: no active bundle installed")

// ErrAlreadyEnrolled is returned when enrolling to a different network or
// device without force.
var ErrAlreadyEnrolled = errors.New("enroll: client is already enrolled")

// BundleMeta records the anti-rollback and conditional-fetch state of the
// currently active verified NetworkBundle.
type BundleMeta struct {
	Seq        uint64   `json:"seq"`
	BundleHash string   `json:"bundle_hash"`
	ChainHead  string   `json:"chain_head"`
	ChainPath  []string `json:"chain_path"`
	OpsDigest  string   `json:"ops_digest,omitempty"`
	OpCount    uint64   `json:"op_count,omitempty"`
	Created    uint64   `json:"created"`
	NotAfter   uint64   `json:"not_after"`
	UpdatedAt  string   `json:"updated_at"`
}

// State is the persisted client enrollment and active bundle metadata.
// Its String and LogValue methods redact BundleToken.
type State struct {
	Version     int         `json:"version"`
	NetworkID   string      `json:"network_id"`
	DeviceID    string      `json:"device_id"`
	BundleToken string      `json:"bundle_token,omitempty"`
	Authorities []Authority `json:"authorities,omitempty"`
	Bundle      *BundleMeta `json:"bundle,omitempty"`
	// AuthorityList is the signed list from the bundles (ADR-0042). Without
	// it, Authorities, the invite's addresses, are used.
	AuthorityList *StoredList `json:"authority_list,omitempty"`
	// LastAuthority is the URL that answered last and RotatedAt the Unix
	// time a round last started elsewhere (selection order).
	LastAuthority string `json:"last_authority,omitempty"`
	RotatedAt     int64  `json:"rotated_at,omitempty"`
}

// String redacts BundleToken.
func (s *State) String() string {
	if s == nil {
		return "<nil>"
	}
	var seq uint64
	if s.Bundle != nil {
		seq = s.Bundle.Seq
	}
	return fmt.Sprintf("State{network_id=%s device_id=%s authorities=%d seq=%d bundle_token=[REDACTED]}",
		s.NetworkID, s.DeviceID, len(s.Authorities), seq)
}

// LogValue implements slog.LogValuer with BundleToken redacted.
func (s *State) LogValue() slog.Value {
	if s == nil {
		return slog.StringValue("<nil>")
	}
	var seq uint64
	if s.Bundle != nil {
		seq = s.Bundle.Seq
	}
	return slog.GroupValue(
		slog.String("network_id", s.NetworkID),
		slog.String("device_id", s.DeviceID),
		slog.Int("authorities", len(s.Authorities)),
		slog.Uint64("seq", seq),
		slog.String("bundle_token", "[REDACTED]"),
	)
}

// Clone returns a deep copy of s.
func (s *State) Clone() *State {
	if s == nil {
		return nil
	}
	cp := *s
	cp.Authorities = slices.Clone(s.Authorities)
	if s.Bundle != nil {
		bm := *s.Bundle
		bm.ChainPath = slices.Clone(s.Bundle.ChainPath)
		cp.Bundle = &bm
	}
	cp.AuthorityList = s.AuthorityList.clone()
	return &cp
}

// NetworkIDBytes decodes NetworkID into 32 bytes.
func (s *State) NetworkIDBytes() ([]byte, error) {
	b, err := hex.DecodeString(s.NetworkID)
	if err != nil || len(b) != crypto.HashSize {
		return nil, errors.New("enroll: invalid network_id in state")
	}
	return b, nil
}

// DeviceIDBytes decodes DeviceID into 1..64 bytes.
func (s *State) DeviceIDBytes() ([]byte, error) {
	b, err := hex.DecodeString(s.DeviceID)
	if err != nil || len(b) < 1 || len(b) > 64 {
		return nil, errors.New("enroll: invalid device_id in state")
	}
	return b, nil
}

// OpsDigestBytes decodes Bundle.OpsDigest if present.
func (s *State) OpsDigestBytes() ([]byte, error) {
	if s.Bundle == nil || s.Bundle.OpsDigest == "" {
		return nil, nil
	}
	b, err := hex.DecodeString(s.Bundle.OpsDigest)
	if err != nil || len(b) != crypto.HashSize {
		return nil, errors.New("enroll: invalid ops_digest in state")
	}
	return b, nil
}

// Local builds the bundle.Local anti-rollback anchor from s.Bundle, or returns
// nil when no bundle is installed yet.
func (s *State) Local() (*bundle.Local, error) {
	if s.Bundle == nil {
		return nil, nil
	}
	bh, err := decodeHash(s.Bundle.BundleHash)
	if err != nil {
		return nil, fmt.Errorf("enroll: state bundle_hash: %w", err)
	}
	path := make([]bundle.Hash, len(s.Bundle.ChainPath))
	for i, h := range s.Bundle.ChainPath {
		parsed, err := decodeHash(h)
		if err != nil {
			return nil, fmt.Errorf("enroll: state chain_path[%d]: %w", i, err)
		}
		path[i] = parsed
	}
	if len(path) == 0 {
		return nil, errors.New("enroll: state chain_path is empty")
	}
	return &bundle.Local{
		Seq:        s.Bundle.Seq,
		BundleHash: bh,
		Chain:      path,
	}, nil
}

func decodeHash(s string) (bundle.Hash, error) {
	var out bundle.Hash
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != len(out) {
		return out, errors.New("expected 64 hex characters")
	}
	copy(out[:], b)
	return out, nil
}

// InstallResult describes the outcome of verifying and installing a bundle.
type InstallResult struct {
	Result       string // bundle.ResultOK or bundle.ResultDuplicate
	Verified     *bundle.Verified
	Seq          uint64
	BundleHash   bundle.Hash
	ChainHead    bundle.Hash
	TokenUpdated bool
	// ListError is why the bundle's authority list was rejected; the bundle
	// is installed all the same.
	ListError error
}

// ActiveBundle is the currently installed verified bundle loaded for offline
// or online operation.
type ActiveBundle struct {
	Verified    *bundle.Verified
	State       *State
	Raw         []byte
	SoftExpired bool
	NowHLC      uint64
}

// SoftExpiryAt returns the UTC time after which b is past soft expiry (the
// earlier of NotAfter and Created + Tactics.SoftExpiryMs when set), or the
// zero Time when unavailable.
func (b *ActiveBundle) SoftExpiryAt() time.Time {
	if b == nil {
		return time.Time{}
	}
	return SoftExpiryAt(b.Verified)
}

// SoftExpiryAt returns the UTC time after which v is past soft expiry (the
// earlier of NotAfter and Created + Tactics.SoftExpiryMs when set), or the
// zero Time when unavailable.
func SoftExpiryAt(v *bundle.Verified) time.Time {
	if v == nil || v.Bundle == nil {
		return time.Time{}
	}
	var at time.Time
	if v.Bundle.NotAfter > 0 {
		at = time.UnixMilli(hlc.FromUint64(v.Bundle.NotAfter).Physical()).UTC()
	}
	if v.View != nil && v.View.Tactics.SoftExpiryMs > 0 && v.Bundle.Created > 0 {
		softMs := v.View.Tactics.SoftExpiryMs
		if softMs <= uint64(math.MaxInt64/int64(time.Millisecond)) {
			createdMs := hlc.FromUint64(v.Bundle.Created).Physical()
			softAt := time.UnixMilli(createdMs).Add(time.Duration(softMs) * time.Millisecond).UTC() //nolint:gosec // G115: bounded above
			if at.IsZero() || softAt.Before(at) {
				at = softAt
			}
		}
	}
	return at
}

// Store manages the client state directory (keys, enrollment state, active
// bundle) with atomic 0600 file writes.
type Store struct {
	dir string
	now func() time.Time
}

// NewStore returns a Store rooted at dir.
func NewStore(dir string) *Store {
	return &Store{dir: dir, now: time.Now}
}

// WithClock overrides the clock used for freshness checks and timestamps.
func (st *Store) WithClock(now func() time.Time) *Store {
	if now != nil {
		st.now = now
	}
	return st
}

// Dir returns the store's root directory.
func (st *Store) Dir() string { return st.dir }

// StatePath returns the path to state.json.
func (st *Store) StatePath() string { return filepath.Join(st.dir, StateFileName) }

// BundlePath returns the path to bundle.cbor.
func (st *Store) BundlePath() string { return filepath.Join(st.dir, BundleFileName) }

// Lock takes the state directory's exclusive install lock, blocking until
// it is free, and returns its release. Every writer of the active bundle
// holds it from reading state.json to writing it back, so two processes
// cannot both pass anti-rollback against the same old state and leave a
// bundle and a state.json from different updates. The lock is advisory
// (flock / LockFileEx) and released by the OS if the process dies.
func (st *Store) Lock() (func(), error) {
	if err := ensureStateDir(st.dir); err != nil {
		return nil, fmt.Errorf("enroll: create state dir: %w", err)
	}
	f, err := openPrivateLockFile(filepath.Join(st.dir, LockFileName))
	if err != nil {
		return nil, fmt.Errorf("enroll: open state lock: %w", err)
	}
	if err := lockFile(f); err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("enroll: lock state dir: %w", err)
	}
	return func() {
		_ = unlockFile(f)
		_ = f.Close()
	}, nil
}

// lockRetry is how often lockContext retries a held lock.
const lockRetry = 50 * time.Millisecond

// lockContext is Lock that gives up when ctx ends, also when the lock is
// only obtained after that: nothing may be installed for an expired caller.
func (st *Store) lockContext(ctx context.Context) (func(), error) {
	if err := ensureStateDir(st.dir); err != nil {
		return nil, fmt.Errorf("enroll: create state dir: %w", err)
	}
	f, err := openPrivateLockFile(filepath.Join(st.dir, LockFileName))
	if err != nil {
		return nil, fmt.Errorf("enroll: open state lock: %w", err)
	}
	for {
		if err := ctx.Err(); err != nil {
			_ = f.Close()
			return nil, fmt.Errorf("enroll: lock state dir: %w", err)
		}
		ok, err := tryLockFile(f)
		if err != nil {
			_ = f.Close()
			return nil, fmt.Errorf("enroll: lock state dir: %w", err)
		}
		if ok {
			if err := ctx.Err(); err != nil {
				_ = unlockFile(f)
				_ = f.Close()
				return nil, fmt.Errorf("enroll: lock state dir: %w", err)
			}
			break
		}
		select {
		case <-ctx.Done():
		case <-time.After(lockRetry):
		}
	}
	return func() {
		_ = unlockFile(f)
		_ = f.Close()
	}, nil
}

// requireNotEnrolled fails unless the state directory holds neither
// state.json nor bundle.cbor. Anything it cannot determine counts as
// enrolled. A bundle without a state is kept too: replacing it would skip
// anti-rollback.
func (st *Store) requireNotEnrolled() error {
	for _, p := range []string{st.StatePath(), st.BundlePath()} {
		switch _, err := os.Lstat(p); {
		case err == nil:
			return ErrAlreadyEnrolled
		case !errors.Is(err, os.ErrNotExist):
			return fmt.Errorf("enroll: check enrollment: %w", err)
		}
	}
	return nil
}

// HasState reports whether state.json exists.
func (st *Store) HasState() bool {
	_, err := os.Stat(st.StatePath())
	return err == nil
}

// HasActiveBundle reports whether both state.json and bundle.cbor exist.
func (st *Store) HasActiveBundle() bool {
	if !st.HasState() {
		return false
	}
	_, err := os.Stat(st.BundlePath())
	return err == nil
}

// LoadState reads and validates state.json.
func (st *Store) LoadState() (*State, error) {
	raw, err := readFileBounded(st.StatePath(), maxStateFileBytes)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("%w in %s (run 'meshvpn enroll <invite>' first)", ErrNotEnrolled, st.dir)
		}
		return nil, fmt.Errorf("enroll: read state: %w", err)
	}
	var s State
	if err := json.Unmarshal(raw, &s); err != nil {
		return nil, errors.New("enroll: invalid state.json format")
	}
	if s.Version != stateFileVersion {
		return nil, fmt.Errorf("enroll: unsupported state version %d", s.Version)
	}
	if _, err := s.NetworkIDBytes(); err != nil {
		return nil, err
	}
	if _, err := s.DeviceIDBytes(); err != nil {
		return nil, err
	}
	for i, a := range s.Authorities {
		if err := a.Validate(); err != nil {
			return nil, fmt.Errorf("enroll: state authorities[%d]: %w", i, err)
		}
	}
	if _, err := s.Local(); err != nil {
		return nil, err
	}
	if _, err := s.OpsDigestBytes(); err != nil {
		return nil, err
	}
	return &s, nil
}

// SaveState atomically writes state.json with mode 0600.
func (st *Store) SaveState(s *State) error {
	if s == nil {
		return errors.New("enroll: nil state")
	}
	cp := s.Clone()
	cp.Version = stateFileVersion
	data, err := json.MarshalIndent(cp, "", "  ")
	if err != nil {
		return fmt.Errorf("enroll: encode state: %w", err)
	}
	data = append(data, '\n')
	return writeFileAtomic(st.StatePath(), data, filePerm)
}

// LoadActiveBundleRaw returns the raw CBOR bytes of the active bundle.
func (st *Store) LoadActiveBundleRaw() ([]byte, error) {
	raw, err := readFileBounded(st.BundlePath(), maxBundleFileBytes)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("%w in %s", ErrNoActiveBundle, st.dir)
		}
		return nil, fmt.Errorf("enroll: read active bundle: %w", err)
	}
	return raw, nil
}

func (st *Store) nowHLC() uint64 {
	return hlc.New(st.now().UnixMilli(), 0).Uint64()
}

// VerifyAndInstall verifies raw with core/bundle.Verify (including chain fork
// resolution per spec/bundle/README.md §6 step 8). It holds Store.Lock across
// reading, verifying, writing, saving state, and rollback so concurrent
// callers (including CLI and daemon processes) cannot interleave and roll back
// a newer installed bundle. If verification fails, the existing active bundle
// and state on disk remain untouched. If ResultOK, the active bundle and state
// (including any rotated BundleToken) are atomically replaced.
func (st *Store) VerifyAndInstall(raw []byte, s *State, key *DeviceKey, opsDigest []byte, opCount uint64) (*InstallResult, error) {
	if s == nil {
		return nil, errors.New("enroll: nil state")
	}
	if key == nil {
		return nil, errors.New("enroll: nil device key")
	}
	unlock, err := st.Lock()
	if err != nil {
		return nil, err
	}
	defer unlock()
	return st.verifyAndInstallLocked(raw, s, key, opsDigest, opCount)
}

// verifyAndInstallLocked requires the caller to hold st.Lock.
func (st *Store) verifyAndInstallLocked(raw []byte, s *State, key *DeviceKey, opsDigest []byte, opCount uint64) (*InstallResult, error) {
	return st.installBundleLocked(raw, s, key, opsDigest, opCount, nil)
}

// installBundleLocked is verifyAndInstallLocked for a bundle that the
// authority served answered with (nil: none).
func (st *Store) installBundleLocked(raw []byte, s *State, key *DeviceKey, opsDigest []byte, opCount uint64, served *Authority) (*InstallResult, error) {
	if s == nil {
		return nil, errors.New("enroll: nil state")
	}
	if key == nil {
		return nil, errors.New("enroll: nil device key")
	}
	netID, err := s.NetworkIDBytes()
	if err != nil {
		return nil, err
	}
	devID, err := s.DeviceIDBytes()
	if err != nil {
		return nil, err
	}
	local, err := s.Local()
	if err != nil {
		return nil, err
	}
	recip := bundle.Recipient{
		NetworkID: netID,
		Kind:      bundle.AudienceDevice,
		ID:        devID,
		BoxKey:    key.Private[:],
	}
	nowHLC := st.nowHLC()
	verified, err := st.verifyWithForkResolution(raw, recip, local, nowHLC)
	if err != nil {
		return nil, err
	}
	res := &InstallResult{
		Result:     verified.Result,
		Verified:   verified,
		Seq:        verified.Bundle.Seq,
		BundleHash: verified.BundleHash,
		ChainHead:  verified.ChainHead,
	}

	list, listErr := nextList(s.AuthorityList, verified, served, nowHLC)
	res.ListError = listErr
	if verified.Result == bundle.ResultDuplicate && st.HasActiveBundle() {
		// An installed bundle may still carry a list not yet stored.
		if sameList(s.AuthorityList, list) {
			return res, nil
		}
		next := s.Clone()
		next.AuthorityList = list
		if err := st.SaveState(next); err != nil {
			return nil, fmt.Errorf("enroll: save state: %w", err)
		}
		return res, nil
	}

	next := s.Clone()
	next.AuthorityList = list
	chainPath := make([]string, len(verified.ChainPath))
	for i, h := range verified.ChainPath {
		chainPath[i] = hex.EncodeToString(h[:])
	}
	meta := &BundleMeta{
		Seq:        verified.Bundle.Seq,
		BundleHash: hex.EncodeToString(verified.BundleHash[:]),
		ChainHead:  hex.EncodeToString(verified.ChainHead[:]),
		ChainPath:  chainPath,
		Created:    verified.Bundle.Created,
		NotAfter:   verified.Bundle.NotAfter,
		UpdatedAt:  st.now().UTC().Format(time.RFC3339),
	}
	if len(opsDigest) == crypto.HashSize {
		meta.OpsDigest = hex.EncodeToString(opsDigest)
	}
	if opCount > 0 {
		meta.OpCount = opCount
	}
	next.Bundle = meta
	if verified.Creds != nil && len(verified.Creds.BundleToken) == bundle.BundleTokenSize {
		tok := base64.RawURLEncoding.EncodeToString(verified.Creds.BundleToken)
		if tok != next.BundleToken {
			res.TokenUpdated = true
			next.BundleToken = tok
		}
	}

	prevRaw, prevErr := st.LoadActiveBundleRaw()
	hadPrev := prevErr == nil
	if prevErr != nil && !errors.Is(prevErr, ErrNoActiveBundle) {
		return nil, prevErr
	}

	// Atomically write the verified bundle first, then state.json so state
	// never points at a missing bundle. Roll back bundle.cbor if saving
	// state.json fails so the two files never disagree.
	if err := writeFileAtomic(st.BundlePath(), raw, filePerm); err != nil {
		return nil, fmt.Errorf("enroll: write active bundle: %w", err)
	}
	if err := st.SaveState(next); err != nil {
		var rbErr error
		if hadPrev {
			rbErr = writeFileAtomic(st.BundlePath(), prevRaw, filePerm)
		} else if rmErr := os.Remove(st.BundlePath()); rmErr != nil && !errors.Is(rmErr, os.ErrNotExist) {
			rbErr = rmErr
		}
		if rbErr != nil {
			return nil, errors.Join(
				fmt.Errorf("enroll: save state: %w", err),
				fmt.Errorf("enroll: rollback active bundle: %w", rbErr),
			)
		}
		return nil, fmt.Errorf("enroll: save state: %w", err)
	}
	return res, nil
}

// verifyWithForkResolution runs bundle.Verify and resolves CodeChainDiverged
// against the active bundle's trust chain per spec/bundle/README.md §6 step 8.
func (st *Store) verifyWithForkResolution(raw []byte, recip bundle.Recipient, local *bundle.Local, nowHLC uint64) (*bundle.Verified, error) {
	v, err := bundle.Verify(raw, recip, local, nowHLC)
	if err == nil || local == nil || bundle.Code(err) != bundle.CodeChainDiverged {
		return v, err
	}
	// Resolve the fork by feeding both branches into a chain.Chain store.
	activeRaw, readErr := st.LoadActiveBundleRaw()
	if readErr != nil {
		return nil, err
	}
	activeBundle, decErr := bundle.DecodeBundle(activeRaw)
	if decErr != nil {
		return nil, err
	}
	candBundle, decErr := bundle.DecodeBundle(raw)
	if decErr != nil {
		return nil, err
	}
	c := chain.New()
	for _, aum := range activeBundle.Chain {
		if _, addErr := c.Add(aum); addErr != nil {
			return nil, err
		}
	}
	candPath := make([]bundle.Hash, 0, len(candBundle.Chain))
	for _, aum := range candBundle.Chain {
		decodedAUM, decAumErr := chain.Decode(aum)
		if decAumErr != nil {
			return nil, err
		}
		h, hashErr := decodedAUM.Hash()
		if hashErr != nil {
			return nil, err
		}
		if _, addErr := c.Add(aum); addErr != nil {
			return nil, err
		}
		candPath = append(candPath, h)
	}
	head, ok := c.Head()
	if !ok {
		return nil, err
	}
	if !bytes.Equal(head[:], candBundle.ChainHead) {
		// Local branch won fork resolution: candidate is on a losing branch.
		return nil, &bundle.Error{Code: bundle.CodeStaleChain}
	}
	// Candidate branch won fork resolution: re-verify keeping Seq/BundleHash
	// anti-rollback checks intact.
	resolvedLocal := &bundle.Local{
		Seq:        local.Seq,
		BundleHash: local.BundleHash,
		Chain:      candPath,
	}
	return bundle.Verify(raw, recip, resolvedLocal, nowHLC)
}

// LoadActiveVerified loads and cryptographically verifies the already-installed
// active bundle for offline/online operation. Per spec/bundle/README.md §6
// step 6, an already-installed bundle is never dropped for its NotAfter age;
// SoftExpired is set when the bundle exceeds Tactics.SoftExpiryMs or NotAfter.
func (st *Store) LoadActiveVerified() (*ActiveBundle, error) {
	s, err := st.LoadState()
	if err != nil {
		return nil, err
	}
	key, err := LoadKey(st.dir)
	if err != nil {
		return nil, err
	}
	raw, err := st.LoadActiveBundleRaw()
	if err != nil {
		return nil, err
	}
	decoded, err := bundle.DecodeBundle(raw)
	if err != nil {
		return nil, fmt.Errorf("enroll: decode active bundle: %w", err)
	}
	netID, err := s.NetworkIDBytes()
	if err != nil {
		return nil, err
	}
	devID, err := s.DeviceIDBytes()
	if err != nil {
		return nil, err
	}
	nowHLC := st.nowHLC()
	verifyNow := nowHLC
	if verifyNow > decoded.NotAfter {
		// Already-installed bundles stay usable offline after NotAfter;
		// still run full signature, chain, network, audience and box checks.
		verifyNow = decoded.NotAfter
	}
	recip := bundle.Recipient{
		NetworkID: netID,
		Kind:      bundle.AudienceDevice,
		ID:        devID,
		BoxKey:    key.Private[:],
	}
	verified, err := bundle.Verify(raw, recip, nil, verifyNow)
	if err != nil {
		return nil, fmt.Errorf("enroll: verify active bundle: %w", err)
	}
	// Guard against bundle.cbor rollback or same-seq substitution against
	// state.json while still allowing a newer valid bundle left by a crash
	// between writing bundle.cbor and state.json.
	if s.Bundle != nil {
		local, err := s.Local()
		if err != nil {
			return nil, err
		}
		if verified.Bundle.Seq < local.Seq {
			return nil, fmt.Errorf("enroll: active bundle seq %d is behind state seq %d", verified.Bundle.Seq, local.Seq)
		}
		if verified.Bundle.Seq == local.Seq && verified.BundleHash != local.BundleHash {
			return nil, fmt.Errorf("enroll: active bundle hash mismatch for seq %d", verified.Bundle.Seq)
		}
	}
	softExpired := nowHLC > decoded.NotAfter
	if !softExpired && verified.View != nil && verified.View.Tactics.SoftExpiryMs > 0 {
		nowMs := hlc.FromUint64(nowHLC).Physical()
		createdMs := hlc.FromUint64(decoded.Created).Physical()
		if ageMs := nowMs - createdMs; ageMs > 0 && uint64(ageMs) > verified.View.Tactics.SoftExpiryMs { //nolint:gosec // G115: ageMs > 0
			softExpired = true
		}
	}
	return &ActiveBundle{
		Verified:    verified,
		State:       s,
		Raw:         raw,
		SoftExpired: softExpired,
		NowHLC:      nowHLC,
	}, nil
}

package androidvpn

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"net/url"
	"regexp"
	"strings"
	"time"

	"meshvpn.local/client/enroll"
	"meshvpn.local/core/authurl"
)

const (
	defaultEnrollTimeout = 30 * time.Second
	maxInviteInputBytes  = 64 << 10
)

var (
	reHTTPSURL  = regexp.MustCompile(`https://[^\s"']+`)
	reDialAddr  = regexp.MustCompile(`dial (?:tcp|udp)[46]? (?:\[[^\]]+\]:\d+|[^\s:]+(?::\d+)?)`)
	reLookupDst = regexp.MustCompile(`lookup [^\s:]+`)
)

// EnrollResult is a secret-free summary of a successful invite enrollment.
// It intentionally omits bearer tokens and authority URLs.
// All fields use gomobile-bindable types.
type EnrollResult struct {
	Status     string
	NetworkID  string
	DeviceID   string
	Seq        int64
	CreatedKey bool
}

// GenerateKey generates a new X25519 device keypair inside stateDir (mode 0600)
// and returns the lowercase hex-encoded public key. The private key never leaves
// stateDir. When force is false and a key already exists, an error is returned
// without modifying the existing key.
func GenerateKey(stateDir string, force bool) (string, error) {
	dir := strings.TrimSpace(stateDir)
	if dir == "" {
		return "", errors.New("androidvpn: state directory is required")
	}
	if err := ensureDir(dir); err != nil {
		return "", fmt.Errorf("androidvpn: state dir: %w", err)
	}
	pub, err := enroll.GenerateKey(dir, force)
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(pub[:]), nil
}

// Enroll parses an inline invite ("meshvpn-invite:..." URI or JSON), ensures
// a device key exists in stateDir (generating one only when missing), and runs
// enroll.Manager.Enroll against the invite's authorities. Returned errors
// redact the invite text, bearer token, and server addresses.
func Enroll(stateDir, invite string, force bool, timeoutSeconds int64) (*EnrollResult, error) {
	return enrollWith(context.Background(), stateDir, invite, force, timeoutSeconds, enroll.NewManager)
}

func enrollWith(
	parent context.Context,
	stateDir, rawInvite string,
	force bool,
	timeoutSeconds int64,
	newMgr func(string) *enroll.Manager,
) (*EnrollResult, error) {
	dir := strings.TrimSpace(stateDir)
	if dir == "" {
		return nil, errors.New("androidvpn: state directory is required")
	}
	timeout, err := validateEnrollTimeout(timeoutSeconds)
	if err != nil {
		return nil, err
	}
	if len(rawInvite) > maxInviteInputBytes {
		return nil, fmt.Errorf("androidvpn: invite exceeds %d bytes", maxInviteInputBytes)
	}

	// ParseInviteArg accepts only inline URIs or JSON (never local file paths).
	inv, err := enroll.ParseInviteArg(rawInvite)
	if err != nil {
		if code := enroll.InviteErrorCode(err); code != "" {
			return nil, fmt.Errorf("enroll: %s", code)
		}
		return nil, errors.New("enroll: invalid invite")
	}

	if err := ensureDir(dir); err != nil {
		return nil, fmt.Errorf("androidvpn: state dir: %w", err)
	}

	createdKey := false
	if _, err := enroll.LoadKey(dir); err != nil {
		if !errors.Is(err, enroll.ErrKeyNotFound) {
			return nil, redactEnrollErr(err, rawInvite, inv)
		}
		if _, genErr := enroll.GenerateKey(dir, false); genErr != nil {
			return nil, redactEnrollErr(genErr, rawInvite, inv)
		}
		createdKey = true
	}

	mgr := newMgr(dir)
	if mgr.Client != nil {
		mgr.Client.Timeout = timeout
	}
	ctx, cancel := context.WithTimeout(parent, timeout*time.Duration(max(1, len(inv.Authorities))))
	defer cancel()

	res, err := mgr.Enroll(ctx, inv, force)
	if err != nil {
		return nil, redactEnrollErr(err, rawInvite, inv)
	}
	return &EnrollResult{
		Status:     string(res.Status),
		NetworkID:  inv.NetworkID,
		DeviceID:   inv.DeviceID,
		Seq:        clampInt64(res.Seq),
		CreatedKey: createdKey,
	}, nil
}

// InstallBundle verifies a signed NetworkBundle (CBOR bytes) against the
// enrolled state and device key in stateDir using enroll.Manager.ImportBytes,
// enforcing full core/bundle verification and anti-rollback. Invalid, stale,
// or wrong-network bundles are rejected without modifying the active bundle.
// Returns the installed bundle sequence number on success.
func InstallBundle(stateDir string, raw []byte) (int64, error) {
	return installBundleWith(context.Background(), stateDir, raw, enroll.NewManager)
}

func installBundleWith(
	ctx context.Context,
	stateDir string,
	raw []byte,
	newMgr func(string) *enroll.Manager,
) (int64, error) {
	dir := strings.TrimSpace(stateDir)
	if dir == "" {
		return 0, errors.New("androidvpn: state directory is required")
	}
	if len(raw) == 0 {
		return 0, errors.New("androidvpn: bundle is empty")
	}
	if err := ensureDir(dir); err != nil {
		return 0, fmt.Errorf("androidvpn: state dir: %w", err)
	}
	mgr := newMgr(dir)
	res, err := mgr.ImportBytes(ctx, bytes.Clone(raw))
	if err != nil {
		return 0, errors.New(sanitizeErr(err))
	}
	return clampInt64(res.Seq), nil
}

func validateEnrollTimeout(timeoutSeconds int64) (time.Duration, error) {
	if timeoutSeconds < 0 {
		return 0, fmt.Errorf("androidvpn: invalid enroll timeout %d", timeoutSeconds)
	}
	if timeoutSeconds == 0 {
		return defaultEnrollTimeout, nil
	}
	// Cap per-authority timeout so total timeout * authorities cannot overflow.
	if timeoutSeconds > math.MaxInt64/int64(time.Second)/64 {
		return 0, fmt.Errorf("androidvpn: enroll timeout %d overflows duration", timeoutSeconds)
	}
	return time.Duration(timeoutSeconds) * time.Second, nil
}

func redactEnrollErr(err error, rawInvite string, inv *enroll.Invite) error {
	if err == nil {
		return nil
	}
	msg := err.Error()
	changed := false

	replace := func(needle string) {
		if needle != "" && strings.Contains(msg, needle) {
			msg = strings.ReplaceAll(msg, needle, "[REDACTED]")
			changed = true
		}
	}

	replace(strings.TrimSpace(rawInvite))
	if inv != nil {
		replace(inv.BundleToken)
		for _, a := range inv.Authorities {
			replace(a.URL)
			replace(authurl.Redact(a.URL))
			if u, parseErr := url.Parse(a.URL); parseErr == nil {
				replace(u.Host)
				replace(u.Hostname())
				for _, p := range []string{u.EscapedPath(), u.Path} {
					if trimmed := strings.Trim(p, "/"); trimmed != "" {
						replace(trimmed)
					}
				}
			}
		}
	}

	if next := reHTTPSURL.ReplaceAllString(msg, "https://[REDACTED]"); next != msg {
		msg = next
		changed = true
	}
	if next := reDialAddr.ReplaceAllString(msg, "dial [REDACTED]"); next != msg {
		msg = next
		changed = true
	}
	if next := reLookupDst.ReplaceAllString(msg, "lookup [REDACTED]"); next != msg {
		msg = next
		changed = true
	}

	clean := sanitizeErr(errors.New(msg))
	if !changed && clean == err.Error() {
		return err
	}
	return errors.New(clean)
}

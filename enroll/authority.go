package enroll

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"mime"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"meshvpn.local/core/authurl"
	"meshvpn.local/core/bundle"
	"meshvpn.local/core/creds"
	"meshvpn.local/core/crypto"
	"meshvpn.local/core/pop"
	csync "meshvpn.local/core/sync"
)

const (
	cborContentType        = "application/cbor"
	maxHealthResponseBytes = 64 << 10
	maxErrorResponseBytes  = 64 << 10
	maxErrorTextBytes      = 256
)

// AuthorityError is a non-200 HTTP error returned by an authority endpoint.
type AuthorityError struct {
	URL        string
	HTTPStatus int
	Code       string
	Detail     string
}

func (e *AuthorityError) Error() string {
	// A plain 404 is the website of a server that does not serve this path.
	if e.HTTPStatus == http.StatusNotFound && e.Code == "" {
		return fmt.Sprintf("authority %s: HTTP %d (the authority address may be outdated)", e.URL, e.HTTPStatus)
	}
	if e.Code != "" && e.Detail != "" {
		return fmt.Sprintf("authority %s: HTTP %d (%s: %s)", e.URL, e.HTTPStatus, e.Code, e.Detail)
	}
	if e.Code != "" {
		return fmt.Sprintf("authority %s: HTTP %d (%s)", e.URL, e.HTTPStatus, e.Code)
	}
	return fmt.Sprintf("authority %s: HTTP %d", e.URL, e.HTTPStatus)
}

// AuthorityClient speaks the v1 authority HTTPS/CBOR protocol (ADR-0031).
type AuthorityClient struct {
	// Timeout bounds each HTTP request. When zero, ADR-0031 §6.1 per-endpoint
	// defaults apply: 15s for Health and GetBundleChallenge, 30s for GetBundle.
	Timeout time.Duration
	// RootCAs optionally overrides system CAs for WebPKI authorities (tests).
	RootCAs *x509.CertPool
	// DialContext, if set, opens the TCP connections to authorities
	// instead of the default dialer, e.g. to bind them to a physical
	// interface or mark them so they bypass the tunnel (an external
	// measurement service, issue #9). TLS, pinning and timeouts are
	// unchanged: the hook only supplies the raw connection. Nil (the
	// default) uses the standard dialer.
	DialContext func(ctx context.Context, network, addr string) (net.Conn, error)
	// ConnectTimeout bounds opening the connection to one address. When
	// zero, DefaultConnectTimeout applies.
	ConnectTimeout time.Duration
}

// DefaultConnectTimeout is the connect timeout per authority address
// (spec/proto/authority/README.md §4.8).
const DefaultConnectTimeout = 5 * time.Second

// dialer returns DialContext bounded by the connect timeout.
func (c *AuthorityClient) dialer() func(ctx context.Context, network, addr string) (net.Conn, error) {
	dial, limit := (&net.Dialer{}).DialContext, DefaultConnectTimeout
	if c != nil && c.DialContext != nil {
		dial = c.DialContext
	}
	if c != nil && c.ConnectTimeout > 0 {
		limit = c.ConnectTimeout
	}
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		ctx, cancel := context.WithTimeout(ctx, limit)
		defer cancel()
		return dial(ctx, network, addr)
	}
}

// NewAuthorityClient creates an AuthorityClient with ADR-0031 default timeouts.
func NewAuthorityClient() *AuthorityClient {
	return &AuthorityClient{}
}

func (c *AuthorityClient) requestTimeout() time.Duration {
	if c != nil && c.Timeout > 0 {
		return c.Timeout
	}
	return time.Duration(csync.DefaultRequestTimeoutMs) * time.Millisecond
}

func (c *AuthorityClient) timeout() time.Duration {
	if c != nil && c.Timeout > 0 {
		return c.Timeout
	}
	return time.Duration(csync.DefaultSyncOpsTimeoutMs) * time.Millisecond
}

// TLSConfigFor builds the TLS 1.3 client configuration for authority a
// (spec/proto/authority/README.md §2.1-§2.2).
func (c *AuthorityClient) TLSConfigFor(a Authority) (*tls.Config, error) {
	if err := a.Validate(); err != nil {
		return nil, err
	}
	pinKey, err := a.PinKeyBytes()
	if err != nil {
		return nil, err
	}
	pinID, err := a.PinIDBytes()
	if err != nil {
		return nil, err
	}
	if len(pinKey) > 0 || len(pinID) > 0 {
		return &tls.Config{
			MinVersion: tls.VersionTLS13,
			//nolint:gosec // G402: ADR-0031 §2.2 pinned Ed25519 SPKI verified in VerifyConnection
			InsecureSkipVerify: true,
			VerifyConnection: func(cs tls.ConnectionState) error {
				if cs.Version < tls.VersionTLS13 {
					return errors.New("authority TLS version below TLS 1.3")
				}
				if len(cs.PeerCertificates) == 0 {
					return errors.New("authority presented no TLS certificate")
				}
				pub, ok := cs.PeerCertificates[0].PublicKey.(ed25519.PublicKey)
				if !ok || len(pub) != ed25519.PublicKeySize {
					return errors.New("authority TLS certificate public key is not Ed25519")
				}
				if len(pinKey) > 0 && subtle.ConstantTimeCompare(pub, pinKey) != 1 {
					return errors.New("authority TLS Ed25519 public key pin mismatch")
				}
				if len(pinID) > 0 {
					nid, err := creds.NodeID(pub)
					if err != nil {
						return err
					}
					if subtle.ConstantTimeCompare(nid, pinID) != 1 {
						return errors.New("authority TLS node_id pin mismatch")
					}
				}
				return nil
			},
		}, nil
	}
	if a.WebPKI {
		var roots *x509.CertPool
		if c != nil {
			roots = c.RootCAs
		}
		return &tls.Config{
			MinVersion: tls.VersionTLS13,
			RootCAs:    roots,
		}, nil
	}
	return nil, errors.New("authority TLS authentication not configured")
}

func (c *AuthorityClient) httpClient(a Authority, reqTimeout time.Duration) (*http.Client, error) {
	tlsCfg, err := c.TLSConfigFor(a)
	if err != nil {
		return nil, err
	}
	tr := &http.Transport{
		DialContext:           c.dialer(),
		TLSClientConfig:       tlsCfg,
		TLSHandshakeTimeout:   min(10*time.Second, reqTimeout),
		ResponseHeaderTimeout: min(15*time.Second, reqTimeout),
		ForceAttemptHTTP2:     true,
		DisableCompression:    true,
	}
	return &http.Client{
		Transport: tr,
		Timeout:   reqTimeout,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}, nil
}

// withDial returns a copy of c that opens its connections with dial.
func (c *AuthorityClient) withDial(dial func(ctx context.Context, network, addr string) (net.Conn, error)) *AuthorityClient {
	cp := *c
	cp.DialContext = dial
	return &cp
}

// redactError removes the secret path of the authority URL rawURL, and secret,
// from err (ADR-0043). err stays wrapped unless its text had to change.
func redactError(err error, rawURL, secret string) error {
	// The URL error of net/http quotes the whole request URL.
	var ue *url.Error
	if errors.As(err, &ue) {
		err = ue.Err
	}
	msg := err.Error()
	if clean := redactText(msg, rawURL, secret); clean != msg {
		return errors.New(clean)
	}
	return err
}

func redactText(s, rawURL, secret string) string {
	if secret != "" {
		s = strings.ReplaceAll(s, secret, "[REDACTED]")
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return s
	}
	for _, p := range []string{u.EscapedPath(), u.Path} {
		if p = strings.Trim(p, "/"); p != "" {
			s = strings.ReplaceAll(s, p, "[REDACTED]")
		}
	}
	return s
}

// Health calls GET /v1/health on authority a (spec/proto/authority/README.md §4.6).
func (c *AuthorityClient) Health(ctx context.Context, a Authority) (*csync.HealthResponse, error) {
	hc, err := c.httpClient(a, c.requestTimeout())
	if err != nil {
		return nil, err
	}
	defer hc.CloseIdleConnections()

	safeURL := authurl.Redact(a.URL)
	target, err := authurl.Join(a.URL, csync.PathHealth)
	if err != nil {
		return nil, err
	}
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return nil, err
	}
	httpReq.Header.Set("Accept", cborContentType)

	resp, err := hc.Do(httpReq)
	if err != nil {
		return nil, fmt.Errorf("authority %s health: %w", safeURL, redactError(err, a.URL, ""))
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		return nil, readAuthorityError(a.URL, resp, "")
	}
	if err := checkCBORContentType(resp.Header, ""); err != nil {
		return nil, fmt.Errorf("authority %s health: %w", safeURL, err)
	}
	body, err := readResponseBody(resp, maxHealthResponseBytes)
	if err != nil {
		return nil, fmt.Errorf("authority %s health: %w", safeURL, err)
	}
	out, err := csync.DecodeHealthResponse(body)
	if err != nil {
		return nil, fmt.Errorf("authority %s health decode: %w", safeURL, err)
	}
	return out, nil
}

// GetBundleChallenge calls POST /v1/bundle/challenge on authority a to obtain
// a single-use X25519 PoP challenge (ADR-0036, spec/proto/authority/README.md §4.4a).
func (c *AuthorityClient) GetBundleChallenge(ctx context.Context, a Authority, req *csync.GetBundleChallengeRequest, bearerToken string) (*csync.GetBundleChallengeResponse, error) {
	if req == nil {
		return nil, errors.New("enroll: nil GetBundleChallengeRequest")
	}
	hc, err := c.httpClient(a, c.requestTimeout())
	if err != nil {
		return nil, err
	}
	defer hc.CloseIdleConnections()
	return c.postChallenge(ctx, hc, a, req, bearerToken)
}

func (c *AuthorityClient) postChallenge(ctx context.Context, hc *http.Client, a Authority, req *csync.GetBundleChallengeRequest, bearerToken string) (*csync.GetBundleChallengeResponse, error) {
	reqBytes, err := req.Encode()
	if err != nil {
		return nil, fmt.Errorf("enroll: encode GetBundleChallengeRequest: %w", err)
	}
	if len(reqBytes) > csync.MaxGetBundleChallengeRequestBytes {
		return nil, fmt.Errorf("enroll: GetBundleChallengeRequest exceeds %d bytes", csync.MaxGetBundleChallengeRequestBytes)
	}
	safeURL := authurl.Redact(a.URL)
	target, err := authurl.Join(a.URL, csync.PathGetBundleChallenge)
	if err != nil {
		return nil, err
	}
	// Apply the spec §6.1 challenge timeout even when reusing hc from GetBundleWithPoP.
	reqCtx, cancel := context.WithTimeout(ctx, c.requestTimeout())
	defer cancel()
	httpReq, err := http.NewRequestWithContext(reqCtx, http.MethodPost, target, bytes.NewReader(reqBytes))
	if err != nil {
		return nil, err
	}
	httpReq.Header.Set("Content-Type", cborContentType)
	httpReq.Header.Set("Accept", cborContentType)
	if bearerToken != "" {
		httpReq.Header.Set("Authorization", "Bearer "+bearerToken)
	}

	resp, err := hc.Do(httpReq)
	if err != nil {
		return nil, wrapRedacted(fmt.Sprintf("authority %s challenge", safeURL), redactError(err, a.URL, bearerToken), bearerToken)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		return nil, readAuthorityError(a.URL, resp, bearerToken)
	}
	if err := checkCBORContentType(resp.Header, bearerToken); err != nil {
		return nil, fmt.Errorf("authority %s challenge: %w", safeURL, err)
	}
	body, err := readResponseBody(resp, csync.MaxGetBundleChallengeResponseBytes)
	if err != nil {
		return nil, wrapRedacted(fmt.Sprintf("authority %s challenge", safeURL), err, bearerToken)
	}
	out, err := csync.DecodeGetBundleChallengeResponse(body)
	if err != nil {
		return nil, wrapRedacted(fmt.Sprintf("authority %s decode GetBundleChallengeResponse", safeURL), err, bearerToken)
	}
	return out, nil
}

// GetBundle calls POST /v1/bundle on authority a with canonical CBOR and
// Bearer bundle_token authentication (spec/proto/authority/README.md §4.4, §5.4).
func (c *AuthorityClient) GetBundle(ctx context.Context, a Authority, req *csync.GetBundleRequest, bearerToken string) (*csync.GetBundleResponse, error) {
	if req == nil {
		return nil, errors.New("enroll: nil GetBundleRequest")
	}
	hc, err := c.httpClient(a, c.timeout())
	if err != nil {
		return nil, err
	}
	defer hc.CloseIdleConnections()
	return c.postBundle(ctx, hc, a, req, bearerToken)
}

func (c *AuthorityClient) postBundle(ctx context.Context, hc *http.Client, a Authority, req *csync.GetBundleRequest, bearerToken string) (*csync.GetBundleResponse, error) {
	reqBytes, err := req.Encode()
	if err != nil {
		return nil, fmt.Errorf("enroll: encode GetBundleRequest: %w", err)
	}
	if len(reqBytes) > csync.MaxGetBundleRequestBytes {
		return nil, fmt.Errorf("enroll: GetBundleRequest exceeds %d bytes", csync.MaxGetBundleRequestBytes)
	}

	safeURL := authurl.Redact(a.URL)
	target, err := authurl.Join(a.URL, csync.PathGetBundle)
	if err != nil {
		return nil, err
	}
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, target, bytes.NewReader(reqBytes))
	if err != nil {
		return nil, err
	}
	httpReq.Header.Set("Content-Type", cborContentType)
	httpReq.Header.Set("Accept", cborContentType)
	if bearerToken != "" {
		httpReq.Header.Set("Authorization", "Bearer "+bearerToken)
	}

	resp, err := hc.Do(httpReq)
	if err != nil {
		return nil, wrapRedacted(fmt.Sprintf("authority %s", safeURL), redactError(err, a.URL, bearerToken), bearerToken)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		return nil, readAuthorityError(a.URL, resp, bearerToken)
	}
	if err := checkCBORContentType(resp.Header, bearerToken); err != nil {
		return nil, fmt.Errorf("authority %s: %w", safeURL, err)
	}
	body, err := readResponseBody(resp, csync.MaxGetBundleResponseBytes)
	if err != nil {
		return nil, wrapRedacted(fmt.Sprintf("authority %s", safeURL), err, bearerToken)
	}
	out, err := csync.DecodeGetBundleResponse(body)
	if err != nil {
		return nil, wrapRedacted(fmt.Sprintf("authority %s decode GetBundleResponse", safeURL), err, bearerToken)
	}
	return out, nil
}

// GetBundleWithPoP runs the ADR-0036 device two-step exchange over a single
// TLS 1.3 connection to authority a: POST /v1/bundle/challenge, open the
// sealed nonce with deviceSK, compute the request-bound HMAC proof, and
// POST /v1/bundle with Pop. On 401 pop_expired it retries once with a fresh
// challenge per spec/proto/authority/README.md §4.4.
func (c *AuthorityClient) GetBundleWithPoP(ctx context.Context, a Authority, req *csync.GetBundleRequest, bearerToken string, deviceSK []byte) (*csync.GetBundleResponse, error) {
	if req == nil {
		return nil, errors.New("enroll: nil GetBundleRequest")
	}
	if len(deviceSK) != crypto.BoxKeySize {
		return nil, fmt.Errorf("enroll: %w", crypto.ErrBoxKeySize)
	}
	hc, err := c.httpClient(a, c.timeout())
	if err != nil {
		return nil, err
	}
	defer hc.CloseIdleConnections()

	safeURL := authurl.Redact(a.URL)
	chReq := &csync.GetBundleChallengeRequest{
		Version:   csync.ProtocolVersion,
		NetworkID: req.NetworkID,
		DeviceID:  req.Audience.ID,
	}
	binding := pop.RequestBinding{
		NetworkID:       req.NetworkID,
		AudienceKind:    req.Audience.Kind,
		AudienceID:      req.Audience.ID,
		KnownSeq:        req.KnownSeq,
		KnownBundleHash: req.KnownBundleHash,
		KnownChainHead:  req.KnownChainHead,
		KnownOpsDigest:  req.KnownOpsDigest,
		KnownOpCount:    req.KnownOpCount,
	}

	for attempt := range 2 {
		chResp, err := c.postChallenge(ctx, hc, a, chReq, bearerToken)
		if err != nil {
			return nil, err
		}
		proof, err := pop.BuildProof(deviceSK, chResp.Box, chResp.ChallengeID, chResp.ExpiresAt, binding)
		if err != nil {
			return nil, wrapRedacted(fmt.Sprintf("authority %s pop challenge open/prove", safeURL), err, bearerToken)
		}
		reqWithPop := *req
		reqWithPop.Pop = &csync.BundlePop{
			ChallengeID: chResp.ChallengeID,
			Proof:       proof[:],
		}
		resp, err := c.postBundle(ctx, hc, a, &reqWithPop, bearerToken)
		if err == nil {
			return resp, nil
		}
		var ae *AuthorityError
		if attempt == 0 && errors.As(err, &ae) && ae.HTTPStatus == http.StatusUnauthorized && ae.Code == csync.CodePopExpired {
			continue
		}
		return nil, err
	}
	return nil, errors.New("enroll: pop retry exhausted")
}

func isCBORContentType(h http.Header) bool {
	ct := h.Get("Content-Type")
	if ct == "" {
		return false
	}
	mediaType, _, err := mime.ParseMediaType(ct)
	return err == nil && mediaType == cborContentType
}

func checkCBORContentType(h http.Header, secret string) error {
	if isCBORContentType(h) {
		return nil
	}
	ct := h.Get("Content-Type")
	if ct == "" {
		return fmt.Errorf("missing Content-Type (expected %s)", cborContentType)
	}
	return fmt.Errorf("unexpected Content-Type %q (expected %s)", sanitizeServerText(ct, secret), cborContentType)
}

func readResponseBody(resp *http.Response, limit int64) ([]byte, error) {
	if resp.ContentLength > limit {
		return nil, fmt.Errorf("response content-length %d exceeds %d-byte limit", resp.ContentLength, limit)
	}
	return readBounded(resp.Body, limit)
}

func readBounded(r io.Reader, limit int64) ([]byte, error) {
	b, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > limit {
		return nil, fmt.Errorf("response exceeds %d-byte limit", limit)
	}
	return b, nil
}

func readAuthorityError(rawURL string, resp *http.Response, secret string) error {
	safeURL := authurl.Redact(rawURL)
	if !isCBORContentType(resp.Header) || resp.ContentLength > maxErrorResponseBytes {
		return &AuthorityError{URL: safeURL, HTTPStatus: resp.StatusCode}
	}
	body, err := readBounded(resp.Body, maxErrorResponseBytes)
	if err != nil {
		return &AuthorityError{URL: safeURL, HTTPStatus: resp.StatusCode}
	}
	ae := parseAuthorityError(safeURL, resp.StatusCode, body, secret)
	ae.Code = redactText(ae.Code, rawURL, "")
	ae.Detail = redactText(ae.Detail, rawURL, "")
	return ae
}

func parseAuthorityError(safeURL string, status int, body []byte, secret string) *AuthorityError {
	ae := &AuthorityError{URL: safeURL, HTTPStatus: status}
	if len(body) > 0 {
		if er, err := csync.DecodeErrorResponse(body); err == nil {
			ae.Code = sanitizeServerText(er.Code, secret)
			ae.Detail = sanitizeServerText(er.Detail, secret)
			if ae.Detail == "" {
				ae.Detail = sanitizeServerText(er.Message, secret)
			}
		}
	}
	return ae
}

func sanitizeServerText(s, secret string) string {
	if s == "" {
		return ""
	}
	if secret != "" && strings.Contains(s, secret) {
		s = strings.ReplaceAll(s, secret, "[REDACTED]")
	}
	var b strings.Builder
	b.Grow(min(len(s), maxErrorTextBytes))
	for i := 0; i < len(s); i++ {
		if b.Len() >= maxErrorTextBytes {
			b.WriteString("...")
			break
		}
		ch := s[i]
		if ch < 0x20 || ch == 0x7f {
			b.WriteByte(' ')
		} else {
			b.WriteByte(ch)
		}
	}
	return b.String()
}

func wrapRedacted(prefix string, err error, secret string) error {
	if secret != "" && strings.Contains(err.Error(), secret) {
		return fmt.Errorf("%s: %s", prefix, strings.ReplaceAll(err.Error(), secret, "[REDACTED]"))
	}
	return fmt.Errorf("%s: %w", prefix, err)
}

// UpdateStatus describes the outcome of a bundle update check.
type UpdateStatus string

// Bundle update outcomes.
const (
	UpdateUpdated     UpdateStatus = "updated"
	UpdateNotModified UpdateStatus = "not_modified"
)

// UpdateResult reports the outcome of Manager.Enroll or Manager.Update.
type UpdateResult struct {
	Status       UpdateStatus
	AuthorityURL string
	Seq          uint64
	BundleHash   bundle.Hash
	ChainHead    bundle.Hash
	TokenUpdated bool
	Verified     *bundle.Verified
	// Channel names how the authority was reached: ChannelDirect or the
	// Name of the Manager.Fallback channel that succeeded.
	Channel string
}

// ChannelDirect names the Manager's own AuthorityClient dialer (direct
// access to the authorities, outside the tunnel).
const ChannelDirect = "direct"

// Channel is a fallback way to reach the authorities (issue #19), e.g.
// through the running engine's tunnel. Only the raw connection changes:
// TLS, pinning, timeouts and bundle verification are the same as for
// direct access, so a channel needs no trust.
type Channel struct {
	// Name is logged and reported in UpdateResult.Channel.
	Name string
	// Dial opens the TCP connection to an authority's host:port.
	Dial func(ctx context.Context, network, addr string) (net.Conn, error)
}

// Manager orchestrates enrollment, authority bundle updates with failover,
// out-of-band file import, and offline bundle loading.
type Manager struct {
	Store  *Store
	Client *AuthorityClient
	// Fallback channels are tried, in order, by Update (an enrolled device)
	// only after every authority failed over the direct channel (Client's
	// own dialer). Each channel again tries every authority in order.
	// Enroll never uses them: first enrollment without a directly
	// reachable authority is out of scope (issue #19).
	Fallback []Channel
	// Log, if set, receives one record per channel that is given up and
	// the channel that succeeded.
	Log *slog.Logger

	// newOnly makes an enrollment fail instead of touching an existing one
	// (set by EnrollNew).
	newOnly bool

	// tried holds the addresses of rounds that ran out of time, shuffle
	// replaces the random order in tests. Neither makes Manager safe for
	// concurrent Update calls.
	tried   map[string]bool
	shuffle func([]Authority)
}

// NewManager creates a Manager using stateDir and default ADR-0031 settings.
func NewManager(stateDir string) *Manager {
	return &Manager{
		Store:  NewStore(stateDir),
		Client: NewAuthorityClient(),
	}
}

// Enroll stores the invite's authority list and pins and fetches + verifies
// the first bundle from the invite's authorities with failover. State and
// bundle are committed atomically only after a valid bundle is verified.
func (m *Manager) Enroll(ctx context.Context, inv *Invite, force bool) (*UpdateResult, error) {
	if err := inv.Validate(); err != nil {
		return nil, err
	}
	key, err := LoadKey(m.Store.Dir())
	if err != nil {
		return nil, err
	}

	s := &State{
		Version:     stateFileVersion,
		NetworkID:   inv.NetworkID,
		DeviceID:    inv.DeviceID,
		BundleToken: inv.BundleToken,
		Authorities: append([]Authority(nil), inv.Authorities...),
	}

	if m.Store.HasState() {
		existing, loadErr := m.Store.LoadState()
		if loadErr == nil {
			sameIdentity := strings.EqualFold(existing.NetworkID, inv.NetworkID) &&
				strings.EqualFold(existing.DeviceID, inv.DeviceID)
			if !sameIdentity && !force {
				return nil, fmt.Errorf("%w (network=%s device=%s; use --force to replace)",
					ErrAlreadyEnrolled, existing.NetworkID, existing.DeviceID)
			}
			// Preserve anti-rollback state when re-enrolling the same device
			// unless --force is explicitly requested.
			if sameIdentity && !force {
				s.Bundle = existing.Bundle
				s.AuthorityList = existing.AuthorityList.afterInvite()
			}
		} else if !force {
			return nil, fmt.Errorf("enroll: existing state is unreadable: %w (use --force to overwrite)", loadErr)
		}
	}

	return m.fetchAndInstall(ctx, s, key, true, nil)
}

// EnrollNew is Enroll for a caller that may only create an enrollment: it
// returns ErrAlreadyEnrolled, and writes nothing, when the state directory
// holds any enrollment or bundle, the same device's included. That is
// checked again under the state lock before writing, so an enrollment made
// by another process meanwhile is kept. Nothing is written once ctx ended.
func (m *Manager) EnrollNew(ctx context.Context, inv *Invite) (*UpdateResult, error) {
	if err := m.Store.requireNotEnrolled(); err != nil {
		return nil, err
	}
	only := *m
	only.newOnly = true
	return only.Enroll(ctx, inv, false)
}

// ImportBytes is ImportFile for a bundle the caller already holds in memory:
// the same verification and anti-rollback against the enrolled state. It
// gives up, installing nothing, if ctx ends before the state lock is taken.
func (m *Manager) ImportBytes(ctx context.Context, raw []byte) (*InstallResult, error) {
	if len(raw) > maxBundleFileBytes {
		return nil, fmt.Errorf("enroll: bundle exceeds %d-byte limit", maxBundleFileBytes)
	}
	key, err := LoadKey(m.Store.Dir())
	if err != nil {
		return nil, err
	}
	unlock, err := m.Store.lockContext(ctx)
	if err != nil {
		return nil, err
	}
	defer unlock()
	s, err := m.Store.LoadState()
	if err != nil {
		return nil, err
	}
	return m.logList(m.Store.verifyAndInstallLocked(raw, s, key, nil, 0))
}

// logList reports an authority list that an installed bundle carried and that
// was rejected.
func (m *Manager) logList(res *InstallResult, err error) (*InstallResult, error) {
	if res != nil && res.ListError != nil && m.Log != nil {
		m.Log.Warn("authority list rejected; keeping the stored one", "reason", res.ListError.Error())
	}
	return res, err
}

// Update fetches a newer bundle from the stored authorities with failover,
// verifies it with core/bundle before use, and atomically replaces the active
// bundle. Any candidate failing verification or older than the current bundle
// is rejected and the current bundle remains active.
func (m *Manager) Update(ctx context.Context) (*UpdateResult, error) {
	key, err := LoadKey(m.Store.Dir())
	if err != nil {
		return nil, err
	}
	s, err := m.Store.LoadState()
	if err != nil {
		return nil, err
	}
	if len(m.Store.Authorities(s)) == 0 {
		return nil, errors.New("enroll: no authorities configured in state")
	}
	return m.fetchAndInstall(ctx, s, key, false, m.Fallback)
}

// fetchAndInstall tries every authority over the direct channel, then, if
// none produced a bundle, every authority again over each fallback channel
// in order. Any failure on the direct channel (unreachable, HTTP error,
// stale or rejected bundle) moves on to the fallbacks: a censor can make
// an authority look broken as well as unreachable, and bundles fetched
// through a fallback are verified exactly like direct ones.
func (m *Manager) fetchAndInstall(ctx context.Context, s *State, key *DeviceKey, isEnroll bool, fallback []Channel) (*UpdateResult, error) {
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
	opsDigest, err := s.OpsDigestBytes()
	if err != nil {
		return nil, err
	}

	req := &csync.GetBundleRequest{
		Version:   csync.ProtocolVersion,
		NetworkID: netID,
		Audience: csync.Audience{
			Kind: csync.AudienceDevice,
			ID:   devID,
		},
	}
	if local != nil {
		req.KnownSeq = local.Seq
		req.KnownBundleHash = bytes.Clone(local.BundleHash[:])
		req.KnownChainHead = bytes.Clone(local.Chain[len(local.Chain)-1][:])
		if len(opsDigest) == 32 {
			req.KnownOpsDigest = opsDigest
		}
		if s.Bundle != nil && s.Bundle.OpCount > 0 {
			req.KnownOpCount = s.Bundle.OpCount
		}
	}

	// An enrollment uses the invite's addresses only.
	current, spare := s.Authorities, []Authority(nil)
	if !isEnroll {
		current, spare = m.Store.authorityTiers(s)
	}
	order, rotated := m.roundOrder(s, current, spare)

	// The direct channel is m.Client itself (its own DialContext).
	channels := append([]Channel{{Name: ChannelDirect}}, fallback...)
	var errs []error
	for i, ch := range channels {
		if i > 0 && ctx.Err() != nil {
			errs = append(errs, fmt.Errorf("channel %s: %w", ch.Name, ctx.Err()))
			break
		}
		client := m.Client
		if i > 0 {
			client = m.Client.withDial(ch.Dial)
		}
		res, served, attempted, chErrs, fatal := m.tryAuthorities(ctx, client, order, s, req, local, key, isEnroll)
		if i == 0 && res == nil && fatal == nil && ctx.Err() != nil {
			m.noteTimedOut(attempted, order)
		}
		if fatal != nil {
			return nil, fatal
		}
		if res != nil {
			res.Channel = ch.Name
			m.rememberAuthority(ctx, s, served, rotated)
			if m.Log != nil {
				m.Log.Info("authority reached", "channel", ch.Name, "authority", res.AuthorityURL, "status", string(res.Status), "seq", res.Seq)
			}
			return res, nil
		}
		joined := errors.Join(chErrs...)
		if m.Log != nil && len(channels) > 1 {
			m.Log.Warn("no authority usable over channel", "channel", ch.Name, "err", joined)
		}
		errs = append(errs, fmt.Errorf("channel %s: %w", ch.Name, joined))
	}
	if len(channels) == 1 {
		return nil, fmt.Errorf("enroll: all %d authorities failed: %w", len(order), errors.Unwrap(errs[0]))
	}
	return nil, fmt.Errorf("enroll: all %d authorities failed over %d channels: %w", len(order), len(channels), errors.Join(errs...))
}

// tryAuthorities is one pass over order with client. It returns the result of
// the first usable authority and its URL, or the errors of those attempted.
// A local failure (saving state) is returned as fatal and ends the update.
func (m *Manager) tryAuthorities(ctx context.Context, client *AuthorityClient, order []Authority, s *State, req *csync.GetBundleRequest, local *bundle.Local, key *DeviceKey, isEnroll bool) (res *UpdateResult, served string, attempted []Authority, errs []error, fatal error) {
	for _, auth := range order {
		if err := ctx.Err(); err != nil {
			errs = append(errs, err)
			break
		}
		attempted = append(attempted, auth)
		safeURL := authurl.Redact(auth.URL)
		resp, err := client.GetBundleWithPoP(ctx, auth, req, s.BundleToken, key.Private[:])
		if err != nil {
			errs = append(errs, err)
			continue
		}
		switch resp.Status {
		case csync.BundleStale:
			errs = append(errs, fmt.Errorf("authority %s: stale (behind local state)", safeURL))
			continue
		case csync.BundleNotModified:
			if local == nil || !m.Store.HasActiveBundle() {
				errs = append(errs, fmt.Errorf("authority %s: returned not_modified with no local bundle", safeURL))
				continue
			}
			if isEnroll {
				// Re-enrolling same device with updated authorities/pins/token
				// while already holding the latest bundle.
				if saveErr := m.saveStateLocked(s); saveErr != nil {
					return nil, "", nil, nil, saveErr
				}
			}
			return &UpdateResult{
				Status:       UpdateNotModified,
				AuthorityURL: safeURL,
				Seq:          local.Seq,
				BundleHash:   local.BundleHash,
				ChainHead:    local.Chain[len(local.Chain)-1],
			}, auth.URL, attempted, nil, nil
		case csync.BundleOK:
			inst, vErr := m.installLocked(ctx, resp.Bundle, s, key, resp.OpsDigest, &auth, isEnroll)
			if vErr != nil {
				// No other authority can make an enrolled directory new.
				if m.newOnly && errors.Is(vErr, ErrAlreadyEnrolled) {
					return nil, "", nil, nil, ErrAlreadyEnrolled
				}
				errs = append(errs, wrapRedacted(fmt.Sprintf("authority %s: bundle rejected", safeURL), vErr, s.BundleToken))
				continue
			}
			status := UpdateUpdated
			if inst.Result == bundle.ResultDuplicate {
				status = UpdateNotModified
				if isEnroll {
					if saveErr := m.saveStateLocked(s); saveErr != nil {
						return nil, "", nil, nil, saveErr
					}
				}
			}
			return &UpdateResult{
				Status:       status,
				AuthorityURL: safeURL,
				Seq:          inst.Seq,
				BundleHash:   inst.BundleHash,
				ChainHead:    inst.ChainHead,
				TokenUpdated: inst.TokenUpdated,
				Verified:     inst.Verified,
			}, auth.URL, attempted, nil, nil
		default:
			errs = append(errs, fmt.Errorf("authority %s: unexpected GetBundle status %d", safeURL, resp.Status))
			continue
		}
	}
	return nil, "", attempted, errs, nil
}

// installLocked verifies and installs raw under the state directory lock
// (Store.Lock). An update verifies against state.json as it is on disk
// under the lock, not as it was before the network round trip, so a bundle
// another process installed meanwhile takes part in anti-rollback. An
// enrollment that keeps the anti-rollback state (s.Bundle set) refreshes
// it the same way.
func (m *Manager) installLocked(ctx context.Context, raw []byte, s *State, key *DeviceKey, opsDigest []byte, served *Authority, isEnroll bool) (*InstallResult, error) {
	var unlock func()
	var err error
	if m.newOnly {
		unlock, err = m.Store.lockContext(ctx)
	} else {
		unlock, err = m.Store.Lock()
	}
	if err != nil {
		return nil, err
	}
	defer unlock()
	if m.newOnly {
		if err := m.Store.requireNotEnrolled(); err != nil {
			return nil, err
		}
	}
	cur := s
	if !isEnroll || s.Bundle != nil {
		fresh, loadErr := m.Store.LoadState()
		if loadErr != nil {
			return nil, loadErr
		}
		if !strings.EqualFold(fresh.NetworkID, s.NetworkID) || !strings.EqualFold(fresh.DeviceID, s.DeviceID) {
			return nil, fmt.Errorf("enroll: state identity changed during update (expected network=%s device=%s)", s.NetworkID, s.DeviceID)
		}
		if isEnroll {
			cur = s.Clone()
			cur.Bundle = fresh.Bundle
			cur.AuthorityList = fresh.AuthorityList.afterInvite()
		} else {
			cur = fresh
		}
	}
	return m.logList(m.Store.installBundleLocked(raw, cur, key, opsDigest, 0, served))
}

func (m *Manager) saveStateLocked(s *State) error {
	// A new enrollment is written only together with its first bundle, so
	// getting here means another process enrolled this directory meanwhile.
	if m.newOnly {
		return ErrAlreadyEnrolled
	}
	unlock, err := m.Store.Lock()
	if err != nil {
		return err
	}
	defer unlock()
	toSave := s
	if s.Bundle != nil {
		fresh, loadErr := m.Store.LoadState()
		if loadErr != nil {
			return loadErr
		}
		if !strings.EqualFold(fresh.NetworkID, s.NetworkID) || !strings.EqualFold(fresh.DeviceID, s.DeviceID) {
			return fmt.Errorf("enroll: state identity changed during enroll (expected network=%s device=%s)", s.NetworkID, s.DeviceID)
		}
		// The list on disk is the newest: installing may have replaced it.
		toSave = s.Clone()
		toSave.AuthorityList = fresh.AuthorityList.afterInvite()
		if fresh.Bundle != nil && fresh.Bundle.Seq > s.Bundle.Seq {
			toSave.Bundle = fresh.Bundle
		}
	}
	return m.Store.SaveState(toSave)
}

// ImportFile reads a NetworkBundle delivered by file, runs full core/bundle
// verification and anti-rollback against the enrolled state, and atomically
// installs it when newer (ResultOK) or accepts an identical active bundle
// (ResultDuplicate). Invalid, expired, or older bundles are rejected without
// modifying the active bundle.
func (m *Manager) ImportFile(bundlePath string) (*InstallResult, error) {
	key, err := LoadKey(m.Store.Dir())
	if err != nil {
		return nil, err
	}
	unlock, err := m.Store.Lock()
	if err != nil {
		return nil, err
	}
	defer unlock()
	s, err := m.Store.LoadState()
	if err != nil {
		return nil, err
	}
	raw, err := readBundleFile(bundlePath)
	if err != nil {
		return nil, err
	}
	return m.logList(m.Store.verifyAndInstallLocked(raw, s, key, nil, 0))
}

// ImportFileWithPin is like ImportFile for a fresh offline device that has
// generated its keypair (meshvpn keygen) and received an out-of-band bundle
// file before contacting any authority (ADR-0027). If state.json already
// exists, its pinned network_id and device_id take precedence and must match.
func (m *Manager) ImportFileWithPin(bundlePath, networkIDHex, deviceIDHex string) (*InstallResult, error) {
	key, err := LoadKey(m.Store.Dir())
	if err != nil {
		return nil, err
	}
	unlock, err := m.Store.Lock()
	if err != nil {
		return nil, err
	}
	defer unlock()

	s, err := m.Store.LoadState()
	if err == nil {
		if networkIDHex != "" && !strings.EqualFold(s.NetworkID, networkIDHex) {
			return nil, fmt.Errorf("enroll: --network-id does not match enrolled network %s", s.NetworkID)
		}
		if deviceIDHex != "" && !strings.EqualFold(s.DeviceID, deviceIDHex) {
			return nil, fmt.Errorf("enroll: --device-id does not match enrolled device %s", s.DeviceID)
		}
		raw, err := readBundleFile(bundlePath)
		if err != nil {
			return nil, err
		}
		return m.logList(m.Store.verifyAndInstallLocked(raw, s, key, nil, 0))
	}
	if !errors.Is(err, ErrNotEnrolled) {
		return nil, err
	}
	if networkIDHex == "" || deviceIDHex == "" {
		return nil, fmt.Errorf("%w in %s (run 'meshvpn enroll <invite>' or pass --network-id and --device-id)", ErrNotEnrolled, m.Store.Dir())
	}
	netBytes, err := hex.DecodeString(networkIDHex)
	if err != nil || len(netBytes) != 32 {
		return nil, errors.New("enroll: --network-id must be 64 hex characters (32 bytes)")
	}
	devBytes, err := hex.DecodeString(deviceIDHex)
	if err != nil || len(devBytes) < 1 || len(devBytes) > 64 {
		return nil, errors.New("enroll: --device-id must be hex encoding 1..64 bytes")
	}
	s = &State{
		Version:   stateFileVersion,
		NetworkID: strings.ToLower(networkIDHex),
		DeviceID:  strings.ToLower(deviceIDHex),
	}
	raw, err := readBundleFile(bundlePath)
	if err != nil {
		return nil, err
	}
	return m.logList(m.Store.verifyAndInstallLocked(raw, s, key, nil, 0))
}

func readBundleFile(bundlePath string) ([]byte, error) {
	f, err := os.Open(bundlePath) //nolint:gosec // user-supplied bundle file path
	if err != nil {
		return nil, fmt.Errorf("enroll: open bundle file: %w", err)
	}
	defer func() { _ = f.Close() }()
	raw, err := readBounded(f, csync.MaxGetBundleResponseBytes)
	if err != nil {
		return nil, fmt.Errorf("enroll: read bundle file: %w", err)
	}
	return raw, nil
}

package enroll

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/url"
	"strings"
	"unicode"
	"unicode/utf8"

	"meshvpn.local/core/authurl"
	"meshvpn.local/core/bundle"
	"meshvpn.local/core/crypto"
)

// InviteVersion is the schema version of the minimal client invite format.
const InviteVersion = 1

// InviteURIPrefix introduces an inline base64url-encoded JSON invite string
// (suitable for CLI arguments or QR codes).
const InviteURIPrefix = "meshvpn-invite:"

// Invite validation error codes (spec/proto/authority/README.md §5.6).
const (
	CodeBadBase64  = "bad_base64"
	CodeBadJSON    = "bad_json"
	CodeBadVersion = "bad_version"
	CodeBadLength  = "bad_length"
	CodeBadValue   = "bad_value"
	CodeBadFields  = "bad_fields"
)

// InviteError is a device invite parsing or validation error carrying a stable
// spec error code from spec/proto/authority/README.md §5.6.
type InviteError struct {
	Code    string
	Message string
}

func (e *InviteError) Error() string {
	if e.Message != "" {
		return fmt.Sprintf("enroll: %s: %s", e.Code, e.Message)
	}
	return "enroll: " + e.Code
}

// InviteErrorCode returns the stable spec error code of err, or "" if none.
func InviteErrorCode(err error) string {
	var e *InviteError
	if errors.As(err, &e) {
		return e.Code
	}
	return ""
}

func inviteErr(code, msg string) error {
	return &InviteError{Code: code, Message: msg}
}

// Authority describes one control-plane authority endpoint and its TLS pin
// (spec/proto/authority/README.md §2.2).
//
// Either PinKey (32-byte raw Ed25519 Node.sign_key) or PinID (32-byte node_id
// per ADR-0019) must be set, unless WebPKI is explicitly true for a public or
// CDN-fronted listener.
type Authority struct {
	URL    string `json:"url"`
	PinKey string `json:"pin_key,omitempty"` // 64 hex chars: authority Ed25519 Node.sign_key
	PinID  string `json:"pin_id,omitempty"`  // 64 hex chars: authority node_id = SHA-256(L("node-id") || lp(pk))
	WebPKI bool   `json:"webpki,omitempty"`  // allow standard CA-verified TLS 1.3 without a pin
}

// String shows the URL without its secret path (ADR-0043).
func (a Authority) String() string {
	return fmt.Sprintf("Authority{url=%s webpki=%t}", authurl.Redact(a.URL), a.WebPKI)
}

// LogValue implements slog.LogValuer like String.
func (a Authority) LogValue() slog.Value { return slog.StringValue(a.String()) }

// Validate checks that the authority URL is HTTPS and that TLS authentication
// is explicitly configured (at least one pin or WebPKI), in the order required
// by spec/proto/authority/README.md §5.6 step 8.
func (a Authority) Validate() error {
	if a.URL == "" {
		return inviteErr(CodeBadValue, "authority url is empty")
	}
	u, err := url.Parse(a.URL)
	if err != nil {
		return inviteErr(CodeBadValue, "invalid authority url")
	}
	if u.Scheme != "https" {
		return inviteErr(CodeBadValue, fmt.Sprintf("authority url %q must use https scheme", authurl.Redact(a.URL)))
	}
	if u.Host == "" {
		return inviteErr(CodeBadValue, fmt.Sprintf("authority url %q missing host", authurl.Redact(a.URL)))
	}
	if a.PinKey != "" {
		if _, err := a.PinKeyBytes(); err != nil {
			return inviteErr(CodeBadLength, fmt.Sprintf("authority %s: %v", u.Host, err))
		}
	}
	if a.PinID != "" {
		if _, err := a.PinIDBytes(); err != nil {
			return inviteErr(CodeBadLength, fmt.Sprintf("authority %s: %v", u.Host, err))
		}
	}
	if a.PinKey == "" && a.PinID == "" && !a.WebPKI {
		return inviteErr(CodeBadFields, fmt.Sprintf("authority %s: must set pin_key, pin_id, or webpki=true", u.Host))
	}
	return nil
}

// PinKeyBytes decodes PinKey into a 32-byte Ed25519 public key.
func (a Authority) PinKeyBytes() ([]byte, error) {
	if a.PinKey == "" {
		return nil, nil
	}
	b, err := hex.DecodeString(a.PinKey)
	if err != nil || len(b) != crypto.PublicKeySize {
		return nil, errors.New("pin_key must be 64 hex characters (32 bytes)")
	}
	return b, nil
}

// PinIDBytes decodes PinID into a 32-byte node_id.
func (a Authority) PinIDBytes() ([]byte, error) {
	if a.PinID == "" {
		return nil, nil
	}
	b, err := hex.DecodeString(a.PinID)
	if err != nil || len(b) != crypto.HashSize {
		return nil, errors.New("pin_id must be 64 hex characters (32 bytes)")
	}
	return b, nil
}

// Invite is the minimal client-side device enrollment invitation.
//
// Binary identifiers use lowercase hex; BundleToken uses unpadded base64url
// (32 ASCII characters representing 24 bytes, spec/proto/authority/README.md §5.4).
type Invite struct {
	Version     int         `json:"version"`
	NetworkID   string      `json:"network_id"`
	DeviceID    string      `json:"device_id"`
	BundleToken string      `json:"bundle_token"`
	Authorities []Authority `json:"authorities"`
}

// String redacts BundleToken.
func (inv *Invite) String() string {
	if inv == nil {
		return "<nil>"
	}
	return fmt.Sprintf("Invite{version=%d network_id=%s device_id=%s authorities=%d bundle_token=[REDACTED]}",
		inv.Version, inv.NetworkID, inv.DeviceID, len(inv.Authorities))
}

// LogValue implements slog.LogValuer with BundleToken redacted.
func (inv *Invite) LogValue() slog.Value {
	if inv == nil {
		return slog.StringValue("<nil>")
	}
	return slog.GroupValue(
		slog.Int("version", inv.Version),
		slog.String("network_id", inv.NetworkID),
		slog.String("device_id", inv.DeviceID),
		slog.Int("authorities", len(inv.Authorities)),
		slog.String("bundle_token", "[REDACTED]"),
	)
}

// Validate checks every field of inv in the deterministic order specified by
// spec/proto/authority/README.md §5.6 steps 3–8.
func (inv *Invite) Validate() error {
	if inv == nil {
		return inviteErr(CodeBadValue, "nil invite")
	}
	if inv.Version != InviteVersion {
		return inviteErr(CodeBadVersion, fmt.Sprintf("unsupported invite version %d", inv.Version))
	}
	if _, err := inv.NetworkIDBytes(); err != nil {
		return inviteErr(CodeBadLength, "invite "+err.Error())
	}
	if _, err := inv.DeviceIDBytes(); err != nil {
		return inviteErr(CodeBadLength, "invite "+err.Error())
	}
	if _, err := inv.BundleTokenBytes(); err != nil {
		return inviteErr(CodeBadLength, "invite "+err.Error())
	}
	if len(inv.Authorities) == 0 {
		return inviteErr(CodeBadValue, "invite must list at least one authority")
	}
	for i, a := range inv.Authorities {
		if err := a.Validate(); err != nil {
			var ie *InviteError
			if errors.As(err, &ie) {
				return inviteErr(ie.Code, fmt.Sprintf("invite authorities[%d]: %s", i, ie.Message))
			}
			return fmt.Errorf("enroll: invite authorities[%d]: %w", i, err)
		}
	}
	return nil
}

// NetworkIDBytes decodes NetworkID (32 bytes).
func (inv *Invite) NetworkIDBytes() ([]byte, error) {
	b, err := hex.DecodeString(inv.NetworkID)
	if err != nil || len(b) != crypto.HashSize {
		return nil, errors.New("network_id must be 64 hex characters (32 bytes)")
	}
	return b, nil
}

// DeviceIDBytes decodes DeviceID (1..64 bytes).
func (inv *Invite) DeviceIDBytes() ([]byte, error) {
	b, err := hex.DecodeString(inv.DeviceID)
	if err != nil || len(b) < 1 || len(b) > 64 {
		return nil, errors.New("device_id must be hex encoding 1..64 bytes")
	}
	return b, nil
}

// BundleTokenBytes decodes BundleToken (24 bytes, unpadded base64url).
func (inv *Invite) BundleTokenBytes() ([]byte, error) {
	if inv.BundleToken == "" {
		return nil, errors.New("bundle_token is required")
	}
	raw, err := decodeBase64URLNoPad(inv.BundleToken)
	if err != nil || len(raw) != bundle.BundleTokenSize {
		return nil, errors.New("bundle_token must be base64url (unpadded) of 24 bytes")
	}
	return raw, nil
}

// EncodeInviteJSON serializes inv as compact UTF-8 JSON with lowercase hex
// identifiers and empty optional Authority fields omitted
// (spec/proto/authority/README.md §5.6).
func EncodeInviteJSON(inv *Invite) ([]byte, error) {
	if err := inv.Validate(); err != nil {
		return nil, err
	}
	norm := Invite{
		Version:     inv.Version,
		NetworkID:   strings.ToLower(inv.NetworkID),
		DeviceID:    strings.ToLower(inv.DeviceID),
		BundleToken: inv.BundleToken,
		Authorities: make([]Authority, len(inv.Authorities)),
	}
	for i, a := range inv.Authorities {
		norm.Authorities[i] = Authority{
			URL:    a.URL,
			PinKey: strings.ToLower(a.PinKey),
			PinID:  strings.ToLower(a.PinID),
			WebPKI: a.WebPKI,
		}
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(&norm); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte{'\n'}), nil
}

// EncodeInviteURI encodes inv as a self-contained "meshvpn-invite:<base64url>"
// string.
func EncodeInviteURI(inv *Invite) (string, error) {
	raw, err := EncodeInviteJSON(inv)
	if err != nil {
		return "", err
	}
	return InviteURIPrefix + base64.RawURLEncoding.EncodeToString(raw), nil
}

// ParseInviteArg parses and validates an invite from either a
// "meshvpn-invite:<base64url>" URI or raw JSON bytes, following the exact
// order of spec/proto/authority/README.md §5.6.
func ParseInviteArg(arg string) (*Invite, error) {
	trimmed := strings.TrimSpace(arg)
	var raw []byte
	if payload, ok := strings.CutPrefix(trimmed, InviteURIPrefix); ok {
		var err error
		raw, err = decodeBase64URLNoPad(payload)
		if err != nil {
			return nil, inviteErr(CodeBadBase64, "invalid base64url in invite URI")
		}
	} else {
		raw = []byte(trimmed)
	}
	return ParseInviteBytes(raw)
}

// ParseInviteBytes parses and validates a JSON invite document per
// spec/proto/authority/README.md §5.6 steps 2–8.
func ParseInviteBytes(raw []byte) (*Invite, error) {
	if !utf8.Valid(raw) {
		return nil, inviteErr(CodeBadJSON, "invite JSON is not valid UTF-8")
	}
	inv, err := decodeInviteJSON(raw)
	if err != nil {
		return nil, err
	}
	if err := inv.Validate(); err != nil {
		return nil, err
	}
	return inv, nil
}

// ParseInvite loads and validates an invite from an inline
// "meshvpn-invite:<base64url>" URI, an inline JSON object, or a path to a JSON
// invite file.
func ParseInvite(arg string) (*Invite, error) {
	trimmed := strings.TrimSpace(arg)
	if trimmed == "" {
		return nil, inviteErr(CodeBadValue, "empty invite argument")
	}
	if strings.HasPrefix(trimmed, InviteURIPrefix) || strings.HasPrefix(trimmed, "{") {
		return ParseInviteArg(trimmed)
	}
	raw, err := readFileBounded(trimmed, maxInviteFileBytes) // user-supplied invite file path
	if err != nil {
		return nil, fmt.Errorf("enroll: read invite file: %w", err)
	}
	return ParseInviteBytes(raw)
}

func decodeBase64URLNoPad(s string) ([]byte, error) {
	if strings.ContainsRune(s, '=') {
		return nil, errors.New("padding not allowed")
	}
	for _, r := range s {
		if unicode.IsSpace(r) {
			return nil, errors.New("whitespace not allowed")
		}
	}
	return base64.RawURLEncoding.Strict().DecodeString(s)
}

func decodeInviteJSON(raw []byte) (*Invite, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	var top map[string]json.RawMessage
	if err := dec.Decode(&top); err != nil || top == nil {
		return nil, inviteErr(CodeBadJSON, "invalid invite JSON")
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return nil, inviteErr(CodeBadJSON, "trailing data after invite JSON")
	}

	ver, err := requireJSONInt(top, "version")
	if err != nil {
		return nil, err
	}
	netID, err := requireJSONString(top, "network_id")
	if err != nil {
		return nil, err
	}
	devID, err := requireJSONString(top, "device_id")
	if err != nil {
		return nil, err
	}
	tok, err := requireJSONString(top, "bundle_token")
	if err != nil {
		return nil, err
	}
	rawAuths, ok := top["authorities"]
	if !ok {
		return nil, inviteErr(CodeBadJSON, "missing authorities")
	}
	var authElems []json.RawMessage
	if err := json.Unmarshal(rawAuths, &authElems); err != nil || authElems == nil {
		return nil, inviteErr(CodeBadJSON, "authorities must be a JSON array")
	}
	auths := make([]Authority, len(authElems))
	for i, elem := range authElems {
		a, err := decodeAuthorityJSON(elem)
		if err != nil {
			return nil, err
		}
		auths[i] = a
	}

	return &Invite{
		Version:     ver,
		NetworkID:   netID,
		DeviceID:    devID,
		BundleToken: tok,
		Authorities: auths,
	}, nil
}

func decodeAuthorityJSON(raw json.RawMessage) (Authority, error) {
	var m map[string]json.RawMessage
	if err := json.Unmarshal(raw, &m); err != nil || m == nil {
		return Authority{}, inviteErr(CodeBadJSON, "authority must be a JSON object")
	}
	u, err := requireJSONString(m, "url")
	if err != nil {
		return Authority{}, err
	}
	pinKey, err := optionalJSONString(m, "pin_key")
	if err != nil {
		return Authority{}, err
	}
	pinID, err := optionalJSONString(m, "pin_id")
	if err != nil {
		return Authority{}, err
	}
	webpki, err := optionalJSONBool(m, "webpki")
	if err != nil {
		return Authority{}, err
	}
	return Authority{
		URL:    u,
		PinKey: pinKey,
		PinID:  pinID,
		WebPKI: webpki,
	}, nil
}

func requireJSONInt(m map[string]json.RawMessage, key string) (int, error) {
	raw, ok := m[key]
	if !ok {
		return 0, inviteErr(CodeBadJSON, "missing "+key)
	}
	var v *int
	if err := json.Unmarshal(raw, &v); err != nil || v == nil {
		return 0, inviteErr(CodeBadJSON, key+" must be an integer")
	}
	return *v, nil
}

func requireJSONString(m map[string]json.RawMessage, key string) (string, error) {
	raw, ok := m[key]
	if !ok {
		return "", inviteErr(CodeBadJSON, "missing "+key)
	}
	var v *string
	if err := json.Unmarshal(raw, &v); err != nil || v == nil {
		return "", inviteErr(CodeBadJSON, key+" must be a string")
	}
	return *v, nil
}

func optionalJSONString(m map[string]json.RawMessage, key string) (string, error) {
	raw, ok := m[key]
	if !ok {
		return "", nil
	}
	var v *string
	if err := json.Unmarshal(raw, &v); err != nil || v == nil {
		return "", inviteErr(CodeBadJSON, key+" must be a string")
	}
	return *v, nil
}

func optionalJSONBool(m map[string]json.RawMessage, key string) (bool, error) {
	raw, ok := m[key]
	if !ok {
		return false, nil
	}
	var v *bool
	if err := json.Unmarshal(raw, &v); err != nil || v == nil {
		return false, inviteErr(CodeBadJSON, key+" must be a boolean")
	}
	return *v, nil
}

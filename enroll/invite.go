package enroll

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"os"
	"strings"

	"meshvpn.local/core/bundle"
	"meshvpn.local/core/crypto"
)

// InviteVersion is the schema version of the minimal client invite format.
const InviteVersion = 1

// InviteURIPrefix introduces an inline base64url-encoded JSON invite string
// (suitable for CLI arguments or QR codes).
const InviteURIPrefix = "meshvpn-invite:"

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

// Validate checks that the authority URL is HTTPS and that TLS authentication
// is explicitly configured (at least one pin or WebPKI).
func (a Authority) Validate() error {
	if a.URL == "" {
		return errors.New("authority url is empty")
	}
	u, err := url.Parse(a.URL)
	if err != nil {
		return fmt.Errorf("invalid authority url %q: %w", a.URL, err)
	}
	if u.Scheme != "https" {
		return fmt.Errorf("authority url %q must use https scheme", a.URL)
	}
	if u.Host == "" {
		return fmt.Errorf("authority url %q missing host", a.URL)
	}
	if a.PinKey != "" {
		if _, err := a.PinKeyBytes(); err != nil {
			return fmt.Errorf("authority %s: %w", u.Host, err)
		}
	}
	if a.PinID != "" {
		if _, err := a.PinIDBytes(); err != nil {
			return fmt.Errorf("authority %s: %w", u.Host, err)
		}
	}
	if a.PinKey == "" && a.PinID == "" && !a.WebPKI {
		return fmt.Errorf("authority %s: must set pin_key, pin_id, or webpki=true", u.Host)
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

// Validate checks every field of inv.
func (inv *Invite) Validate() error {
	if inv == nil {
		return errors.New("enroll: nil invite")
	}
	if inv.Version != InviteVersion {
		return fmt.Errorf("enroll: unsupported invite version %d", inv.Version)
	}
	if _, err := inv.NetworkIDBytes(); err != nil {
		return fmt.Errorf("enroll: invite %w", err)
	}
	if _, err := inv.DeviceIDBytes(); err != nil {
		return fmt.Errorf("enroll: invite %w", err)
	}
	if _, err := inv.BundleTokenBytes(); err != nil {
		return fmt.Errorf("enroll: invite %w", err)
	}
	if len(inv.Authorities) == 0 {
		return errors.New("enroll: invite must list at least one authority")
	}
	for i, a := range inv.Authorities {
		if err := a.Validate(); err != nil {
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

// BundleTokenBytes decodes BundleToken (24 bytes, base64url without padding).
func (inv *Invite) BundleTokenBytes() ([]byte, error) {
	if inv.BundleToken == "" {
		return nil, errors.New("bundle_token is required")
	}
	raw, err := base64.RawURLEncoding.DecodeString(inv.BundleToken)
	if err != nil || len(raw) != bundle.BundleTokenSize {
		return nil, errors.New("bundle_token must be base64url (unpadded) of 24 bytes")
	}
	return raw, nil
}

// EncodeInviteURI encodes inv as a self-contained "meshvpn-invite:<base64url>"
// string.
func EncodeInviteURI(inv *Invite) (string, error) {
	if err := inv.Validate(); err != nil {
		return "", err
	}
	raw, err := json.Marshal(inv)
	if err != nil {
		return "", err
	}
	return InviteURIPrefix + base64.RawURLEncoding.EncodeToString(raw), nil
}

// ParseInvite loads and validates an invite from either an inline
// "meshvpn-invite:<base64url>" string or a path to a JSON invite file.
func ParseInvite(arg string) (*Invite, error) {
	trimmed := strings.TrimSpace(arg)
	if trimmed == "" {
		return nil, errors.New("enroll: empty invite argument")
	}
	var raw []byte
	if payload, ok := strings.CutPrefix(trimmed, InviteURIPrefix); ok {
		var err error
		raw, err = base64.RawURLEncoding.DecodeString(payload)
		if err != nil {
			return nil, errors.New("enroll: invalid base64url in invite URI")
		}
	} else {
		var err error
		raw, err = os.ReadFile(trimmed) //nolint:gosec // user-supplied invite file path
		if err != nil {
			return nil, fmt.Errorf("enroll: read invite file: %w", err)
		}
	}
	var inv Invite
	if err := json.Unmarshal(raw, &inv); err != nil {
		return nil, errors.New("enroll: invalid invite JSON")
	}
	if err := inv.Validate(); err != nil {
		return nil, err
	}
	return &inv, nil
}

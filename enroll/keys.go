package enroll

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"

	"meshvpn.local/core/crypto"
)

// KeyFileName is the file storing the device X25519 box keypair inside the
// client state directory (mode 0600).
const KeyFileName = "device.key"

const keyFileVersion = 1

// ErrKeyExists is returned by GenerateKey when a device key already exists and
// force is false.
var ErrKeyExists = errors.New("enroll: device key already exists")

// ErrKeyNotFound is returned when the device key has not been generated yet.
var ErrKeyNotFound = errors.New("enroll: device key not found")

// DeviceKey holds the device's X25519 keypair (Device.box_key, ADR-0030).
// Its String and LogValue methods redact Private so key material cannot leak
// into logs or formatted errors.
type DeviceKey struct {
	Private crypto.BoxPrivateKey
	Public  crypto.BoxPublicKey
}

// String redacts Private and shows only the public key.
func (k *DeviceKey) String() string {
	if k == nil {
		return "<nil>"
	}
	return fmt.Sprintf("DeviceKey{public=%x private=[REDACTED]}", k.Public[:])
}

// LogValue implements slog.LogValuer with Private redacted.
func (k *DeviceKey) LogValue() slog.Value {
	if k == nil {
		return slog.StringValue("<nil>")
	}
	return slog.GroupValue(
		slog.String("public", hex.EncodeToString(k.Public[:])),
		slog.String("private", "[REDACTED]"),
	)
}

type storedKeyFile struct {
	Version int    `json:"version"`
	BoxPriv string `json:"box_private_key"`
	BoxPub  string `json:"box_public_key"`
}

// KeyPath returns the path to the device key file inside stateDir.
func KeyPath(stateDir string) string {
	return filepath.Join(stateDir, KeyFileName)
}

// GenerateKey generates a new X25519 device keypair using crypto/rand and
// stores it at 0600 inside stateDir. If a key already exists and force is
// false, ErrKeyExists is returned without modifying the file.
func GenerateKey(stateDir string, force bool) (crypto.BoxPublicKey, error) {
	return GenerateKeyFrom(stateDir, force, rand.Reader)
}

// GenerateKeyFrom is like GenerateKey with an explicit randomness source.
func GenerateKeyFrom(stateDir string, force bool, r io.Reader) (crypto.BoxPublicKey, error) {
	if stateDir == "" {
		return crypto.BoxPublicKey{}, errors.New("enroll: empty state dir")
	}
	path := KeyPath(stateDir)
	if !force {
		if _, err := os.Stat(path); err == nil {
			return crypto.BoxPublicKey{}, fmt.Errorf("%w at %s (use --force to overwrite)", ErrKeyExists, path)
		} else if !errors.Is(err, os.ErrNotExist) {
			return crypto.BoxPublicKey{}, fmt.Errorf("enroll: stat key file: %w", err)
		}
	}
	sk, pk, err := crypto.GenerateBoxKey(r)
	if err != nil {
		return crypto.BoxPublicKey{}, fmt.Errorf("enroll: generate device box key: %w", err)
	}
	payload, err := json.MarshalIndent(storedKeyFile{
		Version: keyFileVersion,
		BoxPriv: hex.EncodeToString(sk[:]),
		BoxPub:  hex.EncodeToString(pk[:]),
	}, "", "  ")
	if err != nil {
		return crypto.BoxPublicKey{}, fmt.Errorf("enroll: encode key file: %w", err)
	}
	payload = append(payload, '\n')
	if err := writeFileAtomic(path, payload, filePerm); err != nil {
		return crypto.BoxPublicKey{}, fmt.Errorf("enroll: write key file: %w", err)
	}
	return pk, nil
}

// LoadKey loads the device's X25519 keypair from stateDir.
func LoadKey(stateDir string) (*DeviceKey, error) {
	if stateDir == "" {
		return nil, errors.New("enroll: empty state dir")
	}
	path := KeyPath(stateDir)
	raw, err := os.ReadFile(path) //nolint:gosec // controlled path inside stateDir
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("%w in %s (run 'meshvpn keygen' first)", ErrKeyNotFound, stateDir)
		}
		return nil, fmt.Errorf("enroll: read key file: %w", err)
	}
	var kf storedKeyFile
	if err := json.Unmarshal(raw, &kf); err != nil {
		return nil, errors.New("enroll: invalid key file format")
	}
	if kf.Version != keyFileVersion {
		return nil, fmt.Errorf("enroll: unsupported key file version %d", kf.Version)
	}
	skBytes, err := hex.DecodeString(kf.BoxPriv)
	if err != nil || len(skBytes) != crypto.BoxKeySize {
		return nil, errors.New("enroll: invalid box private key length")
	}
	var sk crypto.BoxPrivateKey
	copy(sk[:], skBytes)
	derivedPub := sk.Public()
	if kf.BoxPub != "" {
		pkBytes, err := hex.DecodeString(kf.BoxPub)
		if err != nil || len(pkBytes) != crypto.BoxKeySize || !bytes.Equal(pkBytes, derivedPub[:]) {
			return nil, errors.New("enroll: key file public key mismatch")
		}
	}
	return &DeviceKey{Private: sk, Public: derivedPub}, nil
}

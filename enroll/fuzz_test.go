package enroll

import (
	"encoding/hex"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	csync "meshvpn.local/core/sync"
)

// Fuzz targets for every parser of untrusted input in this package: invitation
// strings and JSON documents, authority responses and error bodies, and the
// state.json / key files that the client reads back from its state directory.
//
// Run one target with, for example:
//
//	go test -run='^$' -fuzz='^FuzzParseInviteArg$' -fuzztime=30s ./enroll
//
// Each target must never panic and must never allocate without bound on
// attacker-controlled input. Seeds include the valid vectors from
// spec/vectors/authority/invite.json so the fuzzer starts from well-formed
// inputs and mutates towards the edges.

const (
	fuzzNetworkIDHex = "a2dc7ecfbc8796cccaa38a5b0063f4568e9e45d8f7ae9226bc6e0d7d69867717"
	fuzzDeviceIDHex  = "6465762d6c6170746f702d3031"
	fuzzBundleToken  = "qLUz9dZ2Yf4hoq0dMulkGYW6LSlLKtX2"                                 //nolint:gosec // public spec test vector gitleaks:allow
	fuzzPinKeyHex    = "a781f737ce8a3fe79d61d5b9e8c0bd3c8f1d6851fdf6a8abd3e9599e94a571b3" // gitleaks:allow public spec test vector
	fuzzPinIDHex     = "d92fccaa4406e66f0571a6ffa83c2c60b8e0827941016339b2a0444e50b5ee3d"
)

// fuzzInviteJSON is a valid v1 invite with one pin_key, one pin_id and one
// webpki authority (spec/vectors/authority/invite.json, encode-multi-authority).
const fuzzInviteJSON = `{"version":1,"network_id":"` + fuzzNetworkIDHex +
	`","device_id":"` + fuzzDeviceIDHex +
	`","bundle_token":"` + fuzzBundleToken +
	`","authorities":[` +
	`{"url":"https://198.51.100.10:8443","pin_key":"` + fuzzPinKeyHex + `"},` +
	`{"url":"https://192.0.2.20:8443","pin_id":"` + fuzzPinIDHex + `"},` +
	`{"url":"https://auth.example.net","webpki":true}]}`

func FuzzParseInviteArg(f *testing.F) {
	f.Add(fuzzInviteJSON)
	f.Add("  " + fuzzInviteJSON + "\n")
	f.Add(InviteURIPrefix + "")
	f.Add(InviteURIPrefix + "e30")
	f.Add(InviteURIPrefix + "not+base64/with=pad")
	f.Add(InviteURIPrefix + "eyJ2ZXJzaW9uIjoxfQ")
	f.Add("{}")
	f.Add("[]")
	f.Add("null")
	f.Add(`{"version":1,"authorities":[]}`)
	f.Add(`{"version":1,"authorities":[[]]}`)
	f.Add(`{"version":1,"authorities":null}`)
	f.Add(`{"version":1e308,"network_id":"x","device_id":"y","bundle_token":"z","authorities":[]}`)
	f.Add(`{"version":1,"network_id":"` + fuzzNetworkIDHex + `","device_id":"` + fuzzDeviceIDHex +
		`","bundle_token":"` + fuzzBundleToken + `","authorities":[{"url":"https://[::1","webpki":true}]}`)
	f.Add("\xff\xfe invalid utf-8")
	f.Fuzz(func(t *testing.T, arg string) {
		inv, err := ParseInviteArg(arg)
		if err != nil {
			return
		}
		// Accepted invites must re-encode and re-parse to the same invite.
		uri, err := EncodeInviteURI(inv)
		if err != nil {
			t.Fatalf("EncodeInviteURI on accepted invite: %v", err)
		}
		again, err := ParseInviteArg(uri)
		if err != nil {
			t.Fatalf("re-parse of encoded invite: %v", err)
		}
		if again.NetworkID != inv.NetworkID || again.DeviceID != inv.DeviceID ||
			again.BundleToken != inv.BundleToken || len(again.Authorities) != len(inv.Authorities) {
			t.Fatalf("round trip changed invite: %+v vs %+v", inv, again)
		}
	})
}

func FuzzParseInviteBytes(f *testing.F) {
	f.Add([]byte(fuzzInviteJSON))
	f.Add([]byte(fuzzInviteJSON + " trailing"))
	f.Add([]byte(`{"version":1,"network_id":"` + fuzzNetworkIDHex + `"}`))
	f.Add([]byte(`{"version":1,"network_id":"` + fuzzNetworkIDHex + `","device_id":"` + fuzzDeviceIDHex +
		`","bundle_token":"` + fuzzBundleToken + `","authorities":[{"url":"https://a.example","pin_key":5}]}`))
	f.Add([]byte(`{"a":{"a":{"a":{"a":[[[[]]]]]}}}`))
	f.Add([]byte(`{"version":1,"version":2}`))
	f.Add([]byte("{"))
	f.Add([]byte(""))
	f.Fuzz(func(_ *testing.T, raw []byte) {
		_, _ = ParseInviteBytes(raw)
	})
}

// FuzzDecodeAuthorityResponses covers every decoder that runs on a response
// body from an authority: the challenge and bundle responses that enroll
// accepts on success, and the error body that enroll parses on any non-200
// status. The bundle response carries the bundle that is later verified by
// FuzzVerifyAndInstall.
func FuzzDecodeAuthorityResponses(f *testing.F) {
	f.Add([]byte{})
	f.Add([]byte{0xa0})
	f.Add([]byte{0xa1, 0x01, 0x01})
	f.Add([]byte{0xbf, 0xff})
	f.Add([]byte{0x9f, 0xff})
	f.Add([]byte{0xa2, 0x01, 0x01, 0x02, 0x60})
	f.Add([]byte{0xa4, 0x01, 0x01, 0x02, 0x63, 'a', 'b', 'c', 0x03, 0x41, 'm', 0x04, 0x40})
	f.Add([]byte{0x5b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff})
	f.Add([]byte(`{"code":"x","message":"y"}`))
	f.Fuzz(func(t *testing.T, body []byte) {
		if len(body) > int(csync.MaxGetBundleResponseBytes) {
			return
		}
		_, _ = csync.DecodeGetBundleChallengeResponse(body)
		_, _ = csync.DecodeGetBundleResponse(body)
		_, _ = csync.DecodeErrorResponse(body)
		err := parseAuthorityError("https://198.51.100.10:8443", http.StatusUnauthorized, body, "secret-token")
		var ae *AuthorityError
		if errors.As(err, &ae) && strings.Contains(ae.Error(), "secret-token") {
			t.Fatalf("authority error leaked bearer secret: %q", ae.Error())
		}
	})
}

// FuzzLoadState writes arbitrary bytes as state.json and runs the loader that
// runs on every client start.
func FuzzLoadState(f *testing.F) {
	validHash := strings.Repeat("aa", 32)
	f.Add([]byte(`{"version":1,"network_id":"` + fuzzNetworkIDHex + `","device_id":"` + fuzzDeviceIDHex +
		`","bundle_token":"` + fuzzBundleToken + `","authorities":[{"url":"https://198.51.100.10:8443","pin_key":"` +
		fuzzPinKeyHex + `"}],"bundle":{"seq":1,"bundle_hash":"` + validHash + `","chain_head":"` + validHash +
		`","chain_path":["` + validHash + `"],"created":1,"not_after":2,"updated_at":"2026-12-15T00:00:00Z"}}`))
	f.Add([]byte(`{"version":1,"network_id":"` + fuzzNetworkIDHex + `","device_id":"` + fuzzDeviceIDHex + `"}`))
	f.Add([]byte(`{"version":1,"network_id":"x","device_id":"y"}`))
	f.Add([]byte(`{"version":1,"bundle":{"chain_path":[]}}`))
	f.Add([]byte(`{"version":1,"bundle":{"chain_path":["zz"]}}`))
	f.Add([]byte(`{"version":2}`))
	f.Add([]byte(`{"version":1,"authorities":[null]}`))
	f.Add([]byte("{corrupt"))
	f.Add([]byte(""))
	f.Fuzz(func(t *testing.T, data []byte) {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, StateFileName), data, filePerm); err != nil {
			t.Fatal(err)
		}
		st := NewStore(dir)
		s, err := st.LoadState()
		if err != nil {
			return
		}
		// An accepted state must be usable by the local bundle accessors
		// without panicking; the results are not inspected here.
		_, _ = s.Local()
		_, _ = s.OpsDigestBytes()
		_, _ = s.NetworkIDBytes()
		_, _ = s.DeviceIDBytes()
	})
}

// FuzzLoadKey writes arbitrary bytes as the device key file and runs the
// loader used by keygen-dependent commands.
func FuzzLoadKey(f *testing.F) {
	f.Add([]byte(`{"version":1,"box_private_key":"` + strings.Repeat("11", 32) +
		`","box_public_key":"` + strings.Repeat("22", 32) + `"}`))
	f.Add([]byte(`{"version":1,"box_private_key":"zz"}`))
	f.Add([]byte(`{"version":1,"box_private_key":"` + strings.Repeat("00", 31) + `"}`))
	f.Add([]byte(`{"version":9}`))
	f.Add([]byte(`null`))
	f.Add([]byte(""))
	f.Fuzz(func(t *testing.T, data []byte) {
		dir := t.TempDir()
		if err := os.WriteFile(KeyPath(dir), data, filePerm); err != nil {
			t.Fatal(err)
		}
		k, err := LoadKey(dir)
		if err != nil {
			return
		}
		_ = k.String()
	})
}

// FuzzVerifyAndInstall feeds arbitrary bytes as a NetworkBundle file through
// the offline import path (ImportFileWithPin), which runs the full
// core/bundle verification that protects the bundle.cbor state file.
// The device key is copied from a seed directory so a valid seed bundle is
// addressed to the right recipient.
func FuzzVerifyAndInstall(f *testing.F) {
	w := newTestWorld(f)
	seedDir := f.TempDir()
	pub, err := GenerateKey(seedDir, false)
	if err != nil {
		f.Fatal(err)
	}
	keyFile, err := os.ReadFile(KeyPath(seedDir))
	if err != nil {
		f.Fatal(err)
	}
	valid := w.makeBundle(f, bundleOpts{seq: 1, devicePub: pub, entryIPByte: 11})
	f.Add(valid)
	f.Add(valid[:len(valid)/2])
	f.Add(valid[:1])
	f.Add([]byte{})
	f.Add([]byte{0xa0})
	f.Add([]byte{0xd8, 0x18, 0x40})
	netHex := hex.EncodeToString(w.netID[:])
	devHex := hex.EncodeToString(w.deviceID)
	f.Fuzz(func(t *testing.T, raw []byte) {
		dir := t.TempDir()
		if err := os.WriteFile(KeyPath(dir), keyFile, filePerm); err != nil { //nolint:gosec // temp test dir
			t.Fatal(err)
		}
		bundlePath := filepath.Join(dir, "in.cbor")
		if err := os.WriteFile(bundlePath, raw, 0o600); err != nil {
			t.Fatal(err)
		}
		_, _ = NewManager(dir).ImportFileWithPin(bundlePath, netHex, devHex)
	})
}

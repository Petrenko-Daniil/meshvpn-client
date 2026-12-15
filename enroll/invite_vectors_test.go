package enroll

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"reflect"
	"strings"
	"testing"

	"meshvpn.local/spec/vectors"
)

func TestVectorsAuthorityInvite(t *testing.T) {
	vectors.MustLoad(t, "authority/invite").Run(t, func(t *testing.T, c vectors.Case) {
		var kind string
		c.MustInput(t, "kind", &kind)

		switch kind {
		case "encode":
			var inv Invite
			c.MustInput(t, "invite", &inv)

			gotJSON, err := EncodeInviteJSON(&inv)
			if err != nil {
				t.Fatalf("EncodeInviteJSON: %v", err)
			}
			var wantJSON string
			c.MustExpect(t, "json", &wantJSON)
			if string(gotJSON) != wantJSON {
				t.Fatalf("json mismatch:\n got  %s\n want %s", gotJSON, wantJSON)
			}

			gotURI, err := EncodeInviteURI(&inv)
			if err != nil {
				t.Fatalf("EncodeInviteURI: %v", err)
			}
			var wantURI string
			c.MustExpect(t, "uri", &wantURI)
			if gotURI != wantURI {
				t.Fatalf("uri mismatch:\n got  %s\n want %s", gotURI, wantURI)
			}

			checkHexField := func(name string, got []byte) {
				t.Helper()
				var want string
				c.MustExpect(t, name, &want)
				if hex.EncodeToString(got) != want {
					t.Fatalf("%s = %x, want %s", name, got, want)
				}
			}
			nid, err := inv.NetworkIDBytes()
			if err != nil {
				t.Fatal(err)
			}
			did, err := inv.DeviceIDBytes()
			if err != nil {
				t.Fatal(err)
			}
			tok, err := inv.BundleTokenBytes()
			if err != nil {
				t.Fatal(err)
			}
			checkHexField("network_id", nid)
			checkHexField("device_id", did)
			checkHexField("bundle_token", tok)

		case "parse":
			var arg string
			c.MustInput(t, "arg", &arg)

			inv, err := ParseInviteArg(arg)
			if wantCode, isErr := c.ExpectError(); isErr {
				if err == nil {
					t.Fatalf("expected error %q, got nil", wantCode)
				}
				if gotCode := InviteErrorCode(err); gotCode != wantCode {
					t.Fatalf("got error code %q (%v), want %q", gotCode, err, wantCode)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected parse error: %v", err)
			}

			// Verify ParseInvite (CLI entry point) accepts the same URI or raw JSON.
			if inv2, err := ParseInvite(arg); err != nil {
				t.Fatalf("ParseInvite(%q): %v", arg, err)
			} else if !reflect.DeepEqual(inv2, inv) {
				t.Fatalf("ParseInvite mismatch: got %+v, want %+v", inv2, inv)
			}

			var wantVer int
			var wantNet, wantDev, wantTok string
			var wantAuths []Authority
			c.MustExpect(t, "version", &wantVer)
			c.MustExpect(t, "network_id", &wantNet)
			c.MustExpect(t, "device_id", &wantDev)
			c.MustExpect(t, "bundle_token", &wantTok)
			c.MustExpect(t, "authorities", &wantAuths)

			if inv.Version != wantVer {
				t.Fatalf("version = %d, want %d", inv.Version, wantVer)
			}
			nid, err := inv.NetworkIDBytes()
			if err != nil {
				t.Fatal(err)
			}
			did, err := inv.DeviceIDBytes()
			if err != nil {
				t.Fatal(err)
			}
			tok, err := inv.BundleTokenBytes()
			if err != nil {
				t.Fatal(err)
			}
			if hex.EncodeToString(nid) != wantNet {
				t.Fatalf("network_id = %x, want %s", nid, wantNet)
			}
			if hex.EncodeToString(did) != wantDev {
				t.Fatalf("device_id = %x, want %s", did, wantDev)
			}
			if hex.EncodeToString(tok) != wantTok {
				t.Fatalf("bundle_token = %x, want %s", tok, wantTok)
			}
			if !reflect.DeepEqual(inv.Authorities, wantAuths) {
				t.Fatalf("authorities = %+v, want %+v", inv.Authorities, wantAuths)
			}

		default:
			t.Fatalf("unknown vector case kind %q", kind)
		}
	})
}

func TestInviteValidationOrderAndJSONEdgeCases(t *testing.T) {
	netHex := strings.Repeat("aa", 32)
	devHex := "0102"
	tokB64 := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0x11}, 24))
	tokSplit := tokB64[:16] + `\n` + tokB64[16:]
	pinHex := strings.Repeat("bb", 32)
	validAuth := `{"url":"https://198.51.100.10:8443","pin_key":"` + pinHex + `"}`

	cases := []struct {
		name     string
		arg      string
		wantCode string
	}{
		{"bad base64 whitespace", InviteURIPrefix + "eyJ2ZXJza\nW9uIjoxfQ", CodeBadBase64},
		{"bad base64 non-canonical tail", InviteURIPrefix + "e31", CodeBadBase64},
		{"missing version", `{"network_id":"` + netHex + `","device_id":"` + devHex + `","bundle_token":"` + tokB64 + `","authorities":[` + validAuth + `]}`, CodeBadJSON},
		{"null network_id", `{"version":1,"network_id":null,"device_id":"` + devHex + `","bundle_token":"` + tokB64 + `","authorities":[` + validAuth + `]}`, CodeBadJSON},
		{"null authorities", `{"version":1,"network_id":"` + netHex + `","device_id":"` + devHex + `","bundle_token":"` + tokB64 + `","authorities":null}`, CodeBadJSON},
		{"null pin_key", `{"version":1,"network_id":"` + netHex + `","device_id":"` + devHex + `","bundle_token":"` + tokB64 + `","authorities":[{"url":"https://198.51.100.10:8443","pin_key":null,"webpki":true}]}`, CodeBadJSON},
		{"null webpki", `{"version":1,"network_id":"` + netHex + `","device_id":"` + devHex + `","bundle_token":"` + tokB64 + `","authorities":[{"url":"https://198.51.100.10:8443","pin_key":"` + pinHex + `","webpki":null}]}`, CodeBadJSON},
		{"float version", `{"version":1.5,"network_id":"` + netHex + `","device_id":"` + devHex + `","bundle_token":"` + tokB64 + `","authorities":[` + validAuth + `]}`, CodeBadJSON},
		{"trailing json", `{"version":1,"network_id":"` + netHex + `","device_id":"` + devHex + `","bundle_token":"` + tokB64 + `","authorities":[` + validAuth + `]}{}`, CodeBadJSON},
		{"invalid utf8", "{\"version\":1,\"network_id\":\"\xff\"}", CodeBadJSON},
		{"network_id before device_id", `{"version":1,"network_id":"00","device_id":"","bundle_token":"bad","authorities":[]}`, CodeBadLength},
		{"bundle_token before authorities", `{"version":1,"network_id":"` + netHex + `","device_id":"` + devHex + `","bundle_token":"bad","authorities":[]}`, CodeBadLength},
		{"bundle_token whitespace", `{"version":1,"network_id":"` + netHex + `","device_id":"` + devHex + `","bundle_token":"` + tokSplit + `","authorities":[` + validAuth + `]}`, CodeBadLength},
		{"authority url before pin_key", `{"version":1,"network_id":"` + netHex + `","device_id":"` + devHex + `","bundle_token":"` + tokB64 + `","authorities":[{"url":"http://198.51.100.10:8443","pin_key":"00"}]}`, CodeBadValue},
		{"authority pin_key before pin_id", `{"version":1,"network_id":"` + netHex + `","device_id":"` + devHex + `","bundle_token":"` + tokB64 + `","authorities":[{"url":"https://198.51.100.10:8443","pin_key":"00","pin_id":"11"}]}`, CodeBadLength},
		{"authority pin_id before bad_fields", `{"version":1,"network_id":"` + netHex + `","device_id":"` + devHex + `","bundle_token":"` + tokB64 + `","authorities":[{"url":"https://198.51.100.10:8443","pin_id":"11"}]}`, CodeBadLength},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ParseInviteArg(tc.arg)
			if err == nil {
				t.Fatalf("expected error %q, got nil", tc.wantCode)
			}
			if got := InviteErrorCode(err); got != tc.wantCode {
				t.Fatalf("code = %q (%v), want %q", got, err, tc.wantCode)
			}
			if strings.Contains(err.Error(), tokB64) {
				t.Fatalf("error leaked bundle_token: %v", err)
			}
		})
	}
}

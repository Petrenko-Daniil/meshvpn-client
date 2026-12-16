package enroll

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"meshvpn.local/core/crypto"
	"meshvpn.local/core/meshctl"
)

// TestParseMeshctlDeviceInvite is the cross-module check of the device invite
// (spec/proto/authority/README.md §5.6): an invite produced by
// `meshctl device invite` parses and validates here, in both forms.
func TestParseMeshctlDeviceInvite(t *testing.T) {
	stateDir := filepath.Join(t.TempDir(), "meshctl")
	nowMs := int64(1_700_000_000_000)
	run := func(args ...string) string {
		t.Helper()
		nowMs += 1000
		var out, errOut bytes.Buffer
		app := &meshctl.App{
			Stdin:  strings.NewReader(""),
			Stdout: &out,
			Stderr: &errOut,
			Now:    func() int64 { return nowMs },
			Rand:   rand.Reader,
		}
		if err := app.Execute(context.Background(), append([]string{"--state-dir", stateDir}, args...)); err != nil {
			t.Fatalf("meshctl %v: %v\n%s", args, err, errOut.String())
		}
		return out.String()
	}
	field := func(js, key string) string {
		t.Helper()
		var m map[string]any
		if err := json.Unmarshal([]byte(js), &m); err != nil {
			t.Fatalf("meshctl output %q: %v", js, err)
		}
		s, _ := m[key].(string)
		return s
	}

	netID := field(run("--json", "init", "--name", "invite-net", "--no-passphrase"), "network_id")
	signKey := strings.Repeat("a7", 32)
	run("authority", "add", "--url", "https://198.51.100.10:8443", "--sign-key", signKey)
	run("authority", "add", "--url", "https://auth.example.net")
	userID := field(run("--json", "--offline", "user", "add", "--name", "Alice"), "user_id")
	_, boxPub, err := crypto.GenerateBoxKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	devID := field(run("--json", "--offline", "device", "add", "--user", userID,
		"--box-key", hex.EncodeToString(boxPub[:]), "--label", "laptop"), "device_id")

	file := filepath.Join(t.TempDir(), "invite.json")
	uri := strings.TrimSpace(run("device", "invite", "--device", devID, "--out", file, "--webpki"))

	fromURI, err := ParseInvite(uri)
	if err != nil {
		t.Fatalf("ParseInvite(uri): %v", err)
	}
	fromFile, err := ParseInvite(file)
	if err != nil {
		t.Fatalf("ParseInvite(file): %v", err)
	}
	if fromURI.BundleToken != fromFile.BundleToken || fromURI.DeviceID != fromFile.DeviceID {
		t.Fatal("URI and file invites differ")
	}
	if fromURI.NetworkID != netID || fromURI.DeviceID != devID {
		t.Fatalf("invite ids = %s/%s, want %s/%s", fromURI.NetworkID, fromURI.DeviceID, netID, devID)
	}
	if tok, err := fromURI.BundleTokenBytes(); err != nil || len(tok) != 24 {
		t.Fatalf("bundle_token: %d bytes, %v", len(tok), err)
	}
	want := []Authority{
		{URL: "https://198.51.100.10:8443", PinKey: signKey},
		{URL: "https://auth.example.net", WebPKI: true},
	}
	if len(fromURI.Authorities) != 2 || fromURI.Authorities[0] != want[0] || fromURI.Authorities[1] != want[1] {
		t.Fatalf("authorities = %+v, want %+v", fromURI.Authorities, want)
	}
	// Re-encoding with the client encoder reproduces meshctl's bytes.
	raw, err := os.ReadFile(file) //nolint:gosec // test temp file
	if err != nil {
		t.Fatal(err)
	}
	reenc, err := EncodeInviteJSON(fromFile)
	if err != nil {
		t.Fatal(err)
	}
	if string(reenc) != strings.TrimSpace(string(raw)) {
		t.Fatalf("encoders disagree:\n client  %s\n meshctl %s", reenc, raw)
	}
	if u, _ := EncodeInviteURI(fromFile); u != uri {
		t.Fatal("URI encoders disagree")
	}
}

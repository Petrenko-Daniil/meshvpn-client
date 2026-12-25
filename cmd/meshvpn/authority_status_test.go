package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"meshvpn.local/client/enroll"
)

func saveAuthState(t *testing.T, dir string, st *enroll.State) {
	t.Helper()
	if err := os.Chmod(dir, 0o700); err != nil && !os.IsNotExist(err) { //nolint:gosec // G302: directory requires execute bit
		t.Fatal(err)
	}
	if err := enroll.NewStore(dir).SaveState(st); err != nil {
		t.Fatal(err)
	}
}

func TestAuthoritiesViewRedactsSecretPath(t *testing.T) {
	dir := t.TempDir()
	secret := "/secret-base-path-0123456789abcdef"
	saveAuthState(t, dir, &enroll.State{
		NetworkID: strings.Repeat("aa", 32),
		DeviceID:  strings.Repeat("bb", 8),
		Authorities: []enroll.Authority{{
			URL:    "https://user:pw@auth.example.invalid:8443" + secret + "/v1?token=should-never-appear",
			PinKey: strings.Repeat("cd", 32),
		}},
	})
	v := authoritiesView(dir)
	if v == nil {
		t.Fatal("authoritiesView = nil for an enrolled state")
	}
	if v.Source != "invite" || v.Entries != 1 || v.Rejected {
		t.Fatalf("view = %+v", v)
	}
	if len(v.Addresses) != 1 || v.Addresses[0] != "https://auth.example.invalid:8443" {
		t.Fatalf("addresses = %q, want scheme://host:port only", v.Addresses)
	}
	var out bytes.Buffer
	formatAuthorities(&out, v)
	b, err := json.Marshal(statusOutput{Authorities: v})
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{secret, "should-never-appear", "user:pw", "pw@"} {
		if strings.Contains(out.String(), s) || strings.Contains(string(b), s) {
			t.Fatalf("secret %q printed:\n%s\n%s", s, out.String(), b)
		}
	}
	if !strings.Contains(out.String(), "authorities: invite, entries=1") {
		t.Fatalf("text = %q", out.String())
	}
}

func TestAuthoritiesViewMissingState(t *testing.T) {
	if v := authoritiesView(t.TempDir()); v != nil {
		t.Fatalf("view for no state = %+v, want nil", v)
	}
	var out bytes.Buffer
	formatAuthorities(&out, nil)
	if out.Len() != 0 {
		t.Fatalf("nil view printed %q", out.String())
	}
}

func TestAuthoritiesViewRejectedList(t *testing.T) {
	dir := t.TempDir()
	saveAuthState(t, dir, &enroll.State{
		NetworkID:     strings.Repeat("aa", 32),
		DeviceID:      strings.Repeat("bb", 8),
		Authorities:   []enroll.Authority{{URL: "https://auth.example.invalid:8443/x", PinKey: strings.Repeat("cd", 32)}},
		AuthorityList: &enroll.StoredList{Op: []byte("garbage"), Confirmed: true},
	})
	v := authoritiesView(dir)
	if v == nil || !v.Rejected || v.Source != "invite" {
		t.Fatalf("view = %+v", v)
	}
	var out bytes.Buffer
	formatAuthorities(&out, v)
	if !strings.Contains(out.String(), "rejected") {
		t.Fatalf("text = %q, want the rejection", out.String())
	}
}

func TestAuthorityListCheck(t *testing.T) {
	dir := t.TempDir()
	st := &enroll.State{
		NetworkID: strings.Repeat("aa", 32),
		DeviceID:  strings.Repeat("bb", 8),
		Authorities: []enroll.Authority{
			{URL: "https://auth.example.invalid:8443/secret-path-0123456789abcdef", PinKey: strings.Repeat("cd", 32)},
			{URL: "https://203.0.113.9:9443/secret-path-2", PinKey: strings.Repeat("ef", 32)},
		},
		AuthorityList: &enroll.StoredList{Op: []byte("garbage")},
	}
	saveAuthState(t, dir, st)
	store := enroll.NewStore(dir)
	c := authorityListCheck(store, st)
	if c.Name != authorityListCheckName || c.Status != doctorWarn {
		t.Fatalf("check = %+v, want a warning", c)
	}
	if !strings.Contains(c.Detail, "source=invite, entries=2") {
		t.Fatalf("detail = %q, want source and entry count", c.Detail)
	}
	for _, forbidden := range []string{"auth.example.invalid", "203.0.113.9", "8443", "9443", "https://", "secret-path"} {
		if strings.Contains(c.Detail, forbidden) || strings.Contains(c.Hint, forbidden) {
			t.Fatalf("authority_list leaked %q: %+v", forbidden, c)
		}
	}
	if !strings.Contains(c.Hint, "bundle update") {
		t.Fatalf("hint = %q", c.Hint)
	}

	plain := &enroll.State{Authorities: st.Authorities[:1]}
	if c := authorityListCheck(store, plain); c.Status != doctorOK || c.Detail != "source=invite, entries=1" {
		t.Fatalf("no list check = %+v", c)
	}
	if c := authorityListCheck(store, &enroll.State{}); c.Status != doctorSkip {
		t.Fatalf("no authorities check = %+v", c)
	}
}

func TestDoctorAuthorityListRedactsHostAndPort(t *testing.T) {
	dir, _, _, _ := setupDoctorEnrolledDir(t, 42)
	store := enroll.NewStore(dir)
	st, err := store.LoadState()
	if err != nil {
		t.Fatal(err)
	}
	st.Authorities = []enroll.Authority{
		{URL: "https://auth-secret.example.invalid:8443/secret-path-0123456789abcdef", PinKey: strings.Repeat("ab", 32)},
		{URL: "https://203.0.113.9:9443/other-secret", PinKey: strings.Repeat("cd", 32)},
		{URL: "https://[2001:db8::1]:7443/v6-secret", PinKey: strings.Repeat("ef", 32)},
	}
	if err := store.SaveState(st); err != nil {
		t.Fatal(err)
	}

	rep := runDoctor(context.Background(), dir, time.Second, okDoctorDeps(time.Now().UTC()))
	c := doctorCheckByName(t, rep, authorityListCheckName)
	if c.Status != doctorOK || c.Detail != "source=invite, entries=3" {
		t.Fatalf("authority_list = %+v", c)
	}

	jb, err := json.Marshal(rep)
	if err != nil {
		t.Fatal(err)
	}
	var textBuf bytes.Buffer
	formatDoctor(&textBuf, rep)
	combined := string(jb) + "\n" + textBuf.String()
	for _, forbidden := range []string{
		"auth-secret.example.invalid",
		"203.0.113.9",
		"2001:db8::1",
		"8443",
		"9443",
		"7443",
		"https://",
		"secret-path",
		"other-secret",
		"v6-secret",
	} {
		if strings.Contains(combined, forbidden) {
			t.Fatalf("doctor output leaked %q:\n%s", forbidden, combined)
		}
	}
}

func TestKeepKillSwitchStopNotice(t *testing.T) {
	up := keepKillSwitchStopNotice(true)
	if !strings.Contains(up, "stays armed") || strings.Contains(up, "no kill switch") {
		t.Fatalf("connected notice = %q", up)
	}
	down := keepKillSwitchStopNotice(false)
	if strings.Contains(down, "stays armed") || !strings.Contains(down, "no kill switch is armed") {
		t.Fatalf("disconnected notice = %q", down)
	}
	var out bytes.Buffer
	writeKeepKillSwitchStopNotice(&out, false)
	if out.String() != down+"\n" {
		t.Fatalf("written = %q", out.String())
	}
}

func TestKeepKillSwitchUninstallNotice(t *testing.T) {
	up := keepKillSwitchUninstallNotice(true)
	if !strings.Contains(up, "service removed") || !strings.Contains(up, "stays armed") || strings.Contains(up, "no kill switch") {
		t.Fatalf("connected notice = %q", up)
	}
	down := keepKillSwitchUninstallNotice(false)
	if strings.Contains(down, "stays armed") || !strings.Contains(down, "service removed") || !strings.Contains(down, "no kill switch is armed") {
		t.Fatalf("disconnected notice = %q", down)
	}
	var out bytes.Buffer
	writeKeepKillSwitchUninstallNotice(&out, true)
	if out.String() != up+"\n" {
		t.Fatalf("written = %q", out.String())
	}
}

func TestTunnelUpAtReadsStatusFile(t *testing.T) {
	dir := t.TempDir()
	now := time.Now().UTC()
	alive := func(int) bool { return true }
	write := func(r statusReport) {
		t.Helper()
		b, err := json.Marshal(r)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, statusFileName), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(statusReport{State: statusStopped, Mode: "tun", PID: 4242, Running: false, UpdatedAt: now})
	if tunnelUpAt(dir, now, alive) {
		t.Fatal("disconnected agent reported a tunnel up")
	}
	write(statusReport{State: statusConnected, Mode: "tun", PID: 4242, Running: true, UpdatedAt: now})
	if !tunnelUpAt(dir, now, alive) {
		t.Fatal("connected tunnel not reported up")
	}
}

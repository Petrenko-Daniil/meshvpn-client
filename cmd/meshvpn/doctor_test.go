package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"meshvpn.local/client/enroll"
	"meshvpn.local/core/hlc"
	csync "meshvpn.local/core/sync"
)

func setupDoctorEnrolledDir(t *testing.T, entryByte byte) (string, *cliTestFixture, enroll.Authority, string) {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil { //nolint:gosec // G302: directory requires execute bit
		t.Fatal(err)
	}
	f := newCLITestFixture(t)
	pub, err := enroll.GenerateKey(dir, true)
	if err != nil {
		t.Fatal(err)
	}
	_, tok := f.token(t)
	auth := enroll.Authority{
		URL:    "https://auth-secret.example.invalid:8443/v1?token=should-never-appear",
		PinKey: strings.Repeat("ab", 32),
		PinID:  strings.Repeat("cd", 32),
	}
	raw := f.makeBundle(t, pub, 5, entryByte, false)
	st := &enroll.State{
		NetworkID:   hex.EncodeToString(f.netID[:]),
		DeviceID:    hex.EncodeToString(f.deviceID),
		BundleToken: tok,
		Authorities: []enroll.Authority{auth},
	}
	key, err := enroll.LoadKey(dir)
	if err != nil {
		t.Fatal(err)
	}
	store := enroll.NewStore(dir)
	if _, err := store.VerifyAndInstall(raw, st, key, nil, 0); err != nil {
		t.Fatal(err)
	}
	return dir, f, auth, tok
}

func doctorCheckByName(t *testing.T, rep doctorReport, name string) doctorCheck {
	t.Helper()
	for _, c := range rep.Checks {
		if c.Name == name {
			return c
		}
	}
	t.Fatalf("missing check %q in %+v", name, rep.Checks)
	return doctorCheck{}
}

func okDoctorDeps(now time.Time) doctorDeps {
	return doctorDeps{
		now: func() time.Time { return now },
		health: func(_ context.Context, _ enroll.Authority, _ time.Duration) (*csync.HealthResponse, error) {
			return &csync.HealthResponse{
				Version: 1,
				OK:      true,
				TimeHLC: hlc.New(now.UnixMilli(), 0).Uint64(),
			}, nil
		},
		dialTCP: func(_ context.Context, _ string) error { return nil },
		checkPerms: func(_ string) doctorCheck {
			return doctorCheck{Name: "state_dir_perms", Status: doctorOK, Detail: "dir mode 0700"}
		},
		checkTUNPriv: func() doctorCheck {
			return doctorCheck{Name: "tun_privileges", Status: doctorOK, Detail: "privileged, tun present"}
		},
		checkTooling: func() doctorCheck {
			return doctorCheck{Name: "system_tools", Status: doctorOK, Detail: "nft and ip found"}
		},
		checkVPNConflict: func(context.Context, bool) doctorCheck {
			return doctorCheck{Name: "vpn_conflict", Status: doctorOK, Detail: "no conflicting VPN or proxy routes or policy rules found"}
		},
		lookupHost: func(context.Context, string) ([]string, error) {
			return []string{"192.0.2.1"}, nil
		},
		processAlive: func(int) bool { return false },
	}
}

func stubHostDoctorProbes(t *testing.T) {
	t.Helper()
	prev := doctorDepsProvider
	doctorDepsProvider = func() doctorDeps {
		d := defaultDoctorDeps()
		d.checkVPNConflict = func(context.Context, bool) doctorCheck {
			return doctorCheck{Name: "vpn_conflict", Status: doctorOK, Detail: "no conflicting VPN or proxy routes or policy rules found"}
		}
		d.lookupHost = func(context.Context, string) ([]string, error) {
			return []string{"192.0.2.1"}, nil
		}
		return d
	}
	t.Cleanup(func() { doctorDepsProvider = prev })
}

func TestDoctorHealthyAndNoSecrets(t *testing.T) {
	dir, f, auth, tok := setupDoctorEnrolledDir(t, 42)
	key, err := enroll.LoadKey(dir)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	deps := okDoctorDeps(now)

	var dialedAddr string
	deps.dialTCP = func(_ context.Context, addr string) error {
		dialedAddr = addr
		return nil
	}

	rep := runDoctor(context.Background(), dir, 2*time.Second, deps)
	if !rep.OK || rep.Summary.Fail != 0 || rep.Summary.Warn != 0 {
		t.Fatalf("expected all ok, got summary=%+v checks=%+v", rep.Summary, rep.Checks)
	}
	if dialedAddr != "198.51.100.42:443" {
		t.Fatalf("expected TCP dial to 198.51.100.42:443, got %q", dialedAddr)
	}
	if got := doctorCheckByName(t, rep, "enrollment").Status; got != doctorOK {
		t.Fatalf("enrollment=%s", got)
	}
	if got := doctorCheckByName(t, rep, "bundle").Status; got != doctorOK {
		t.Fatalf("bundle=%s", got)
	}
	if got := doctorCheckByName(t, rep, "clock_skew").Status; got != doctorOK {
		t.Fatalf("clock_skew=%s", got)
	}
	if got := doctorCheckByName(t, rep, "authority_reachability").Status; got != doctorOK {
		t.Fatalf("authority_reachability=%s", got)
	}
	if got := doctorCheckByName(t, rep, "entries_reachable").Status; got != doctorOK {
		t.Fatalf("entries_reachable=%s", got)
	}
	if got := doctorCheckByName(t, rep, "vpn_conflict").Status; got != doctorOK {
		t.Fatalf("vpn_conflict=%s", got)
	}
	if got := doctorCheckByName(t, rep, "dns_resolution").Status; got != doctorOK {
		t.Fatalf("dns_resolution=%s", got)
	}

	jb, err := json.Marshal(rep)
	if err != nil {
		t.Fatal(err)
	}
	var textBuf bytes.Buffer
	formatDoctor(&textBuf, rep)
	combined := string(jb) + "\n" + textBuf.String()
	al := doctorCheckByName(t, rep, authorityListCheckName)
	if al.Status != doctorOK || al.Detail != "source=invite, entries=1" {
		t.Fatalf("authority_list = %+v, want ok with source=invite, entries=1", al)
	}
	for _, forbidden := range []string{
		tok,
		hex.EncodeToString(key.Private[:]),
		hex.EncodeToString(key.Public[:]),
		hex.EncodeToString(f.netID[:]),
		hex.EncodeToString(f.deviceID),
		auth.URL,
		"https://auth-secret.example.invalid:8443",
		"auth-secret.example.invalid",
		":8443",
		auth.PinKey,
		auth.PinID,
		"198.51.100.42",
		"www.example.com",
		"should-never-appear",
	} {
		if strings.Contains(combined, forbidden) {
			t.Fatalf("doctor output leaked forbidden value %q:\n%s", forbidden, combined)
		}
	}
}

func TestDoctorRedactsSecretsInErrors(t *testing.T) {
	dir, f, auth, tok := setupDoctorEnrolledDir(t, 77)
	key, err := enroll.LoadKey(dir)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	deps := okDoctorDeps(now)
	privHex := hex.EncodeToString(key.Private[:])
	pubHex := hex.EncodeToString(key.Public[:])

	deps.health = func(_ context.Context, _ enroll.Authority, _ time.Duration) (*csync.HealthResponse, error) {
		return nil, fmt.Errorf("dial tcp 203.0.113.9:8443 url=%s bearer %s priv=%s pub=%s net=%s invite=meshvpn-invite:secret123 v6=[2001:db8::1]:443 bare=2001:db8::2 sni=www.example.com",
			auth.URL, tok, privHex, pubHex, hex.EncodeToString(f.netID[:]))
	}
	deps.dialTCP = func(_ context.Context, _ string) error {
		return errors.New("connect 198.51.100.77:443 refused password=supersecret token=tok999")
	}

	rep := runDoctor(context.Background(), dir, 2*time.Second, deps)
	authC := doctorCheckByName(t, rep, "authority_reachability")
	entryC := doctorCheckByName(t, rep, "entries_reachable")
	clockC := doctorCheckByName(t, rep, "clock_skew")
	if authC.Status != doctorFail || authC.Hint == "" {
		t.Fatalf("expected authority fail with hint, got %+v", authC)
	}
	if entryC.Status != doctorFail || entryC.Hint == "" {
		t.Fatalf("expected entries fail with hint, got %+v", entryC)
	}
	if clockC.Status != doctorSkip {
		t.Fatalf("expected clock_skew skip when authority unreachable, got %+v", clockC)
	}

	jb, err := json.Marshal(rep)
	if err != nil {
		t.Fatal(err)
	}
	out := string(jb)
	for _, forbidden := range []string{
		"203.0.113.9",
		"198.51.100.77",
		"2001:db8::1",
		"2001:db8::2",
		"https://auth-secret.example.invalid:8443",
		"auth-secret.example.invalid",
		":8443",
		tok,
		privHex,
		pubHex,
		hex.EncodeToString(f.netID[:]),
		"secret123",
		"www.example.com",
		"supersecret",
		"tok999",
		"should-never-appear",
	} {
		if strings.Contains(out, forbidden) {
			t.Fatalf("redacted output still contains %q: %s", forbidden, out)
		}
	}
}

func TestDoctorNotEnrolledAndCorruptState(t *testing.T) {
	emptyDir := t.TempDir()
	now := time.Now().UTC()
	rep := runDoctor(context.Background(), emptyDir, time.Second, okDoctorDeps(now))
	if rep.OK {
		t.Fatalf("expected fail for empty state dir")
	}
	enr := doctorCheckByName(t, rep, "enrollment")
	if enr.Status != doctorFail || enr.Hint == "" {
		t.Fatalf("expected enrollment fail with hint, got %+v", enr)
	}
	if got := doctorCheckByName(t, rep, "bundle").Status; got != doctorSkip {
		t.Fatalf("bundle=%s, want skip", got)
	}
	if got := doctorCheckByName(t, rep, "authority_reachability").Status; got != doctorSkip {
		t.Fatalf("authority=%s, want skip", got)
	}

	// Corrupt state.json
	corruptDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(corruptDir, enroll.StateFileName), []byte("{bad"), 0o600); err != nil {
		t.Fatal(err)
	}
	rep2 := runDoctor(context.Background(), corruptDir, time.Second, okDoctorDeps(now))
	if got := doctorCheckByName(t, rep2, "enrollment"); got.Status != doctorFail || got.Hint == "" {
		t.Fatalf("expected corrupt state fail with hint, got %+v", got)
	}
	// Verify doctor did not create any files in emptyDir.
	entries, err := os.ReadDir(emptyDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("doctor modified emptyDir: %v", entries)
	}
}

func TestDoctorMissingKeyAndMissingBundleAndNoAuthority(t *testing.T) {
	dir, _, _, _ := setupDoctorEnrolledDir(t, 11)
	now := time.Now().UTC()

	// Missing bundle.cbor
	bundlePath := filepath.Join(dir, enroll.BundleFileName)
	savedBundle, err := os.ReadFile(bundlePath) //nolint:gosec // G304: test temp dir path
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(bundlePath); err != nil {
		t.Fatal(err)
	}
	rep := runDoctor(context.Background(), dir, time.Second, okDoctorDeps(now))
	if got := doctorCheckByName(t, rep, "bundle"); got.Status != doctorFail || got.Hint == "" {
		t.Fatalf("missing bundle: got %+v", got)
	}

	// Corrupt bundle.cbor
	if err := os.WriteFile(bundlePath, []byte("not-cbor"), 0o600); err != nil {
		t.Fatal(err)
	}
	rep = runDoctor(context.Background(), dir, time.Second, okDoctorDeps(now))
	if got := doctorCheckByName(t, rep, "bundle"); got.Status != doctorFail || got.Hint == "" {
		t.Fatalf("corrupt bundle: got %+v", got)
	}

	// Restore bundle, remove device.key
	if err := os.WriteFile(bundlePath, savedBundle, 0o600); err != nil { //nolint:gosec // G703: test temp dir path
		t.Fatal(err)
	}
	if err := os.Remove(enroll.KeyPath(dir)); err != nil {
		t.Fatal(err)
	}
	rep = runDoctor(context.Background(), dir, time.Second, okDoctorDeps(now))
	if got := doctorCheckByName(t, rep, "enrollment"); got.Status != doctorFail || got.Hint == "" {
		t.Fatalf("missing key: got %+v", got)
	}
}

func TestDoctorBundleSoftExpiryAndFutureCreated(t *testing.T) {
	dir, _, _, _ := setupDoctorEnrolledDir(t, 12)

	// Past 24h soft expiry
	pastSoft := time.Now().UTC().Add(26 * time.Hour)
	rep := runDoctor(context.Background(), dir, time.Second, okDoctorDeps(pastSoft))
	bc := doctorCheckByName(t, rep, "bundle")
	if bc.Status != doctorWarn || bc.Hint == "" || !strings.Contains(bc.Detail, "soft-expired") {
		t.Fatalf("expected soft-expired warn, got %+v", bc)
	}

	// Bundle created in the future (>5m)
	inPast := time.Now().UTC().Add(-20 * time.Minute)
	rep = runDoctor(context.Background(), dir, time.Second, okDoctorDeps(inPast))
	bc = doctorCheckByName(t, rep, "bundle")
	if bc.Status != doctorWarn || bc.Hint == "" || !strings.Contains(bc.Detail, "future") {
		t.Fatalf("expected future bundle warn, got %+v", bc)
	}
}

func TestDoctorClockSkewThresholds(t *testing.T) {
	dir, _, _, _ := setupDoctorEnrolledDir(t, 13)
	now := time.Now().UTC()

	cases := []struct {
		name string
		skew time.Duration
		want string
	}{
		{"ok", 30 * time.Second, doctorOK},
		{"warn", 3 * time.Minute, doctorWarn},
		{"fail", 8 * time.Minute, doctorFail},
		{"fail_negative", -10 * time.Minute, doctorFail},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			deps := okDoctorDeps(now)
			deps.health = func(_ context.Context, _ enroll.Authority, _ time.Duration) (*csync.HealthResponse, error) {
				return &csync.HealthResponse{
					Version: 1,
					OK:      true,
					TimeHLC: hlc.New(now.Add(-tc.skew).UnixMilli(), 0).Uint64(),
				}, nil
			}
			rep := runDoctor(context.Background(), dir, time.Second, deps)
			cc := doctorCheckByName(t, rep, "clock_skew")
			if cc.Status != tc.want {
				t.Fatalf("skew=%v got %+v, want %s", tc.skew, cc, tc.want)
			}
			if tc.want != doctorOK && cc.Hint == "" {
				t.Fatalf("expected fix hint for %+v", cc)
			}
		})
	}
}

func TestDoctorPartialAuthorityAndEntries(t *testing.T) {
	dir, _, _, _ := setupDoctorEnrolledDir(t, 14)
	store := enroll.NewStore(dir)
	st, err := store.LoadState()
	if err != nil {
		t.Fatal(err)
	}
	st.Authorities = append(st.Authorities, enroll.Authority{
		URL:    "https://auth2-secret.example.invalid:8443",
		PinKey: strings.Repeat("ef", 32),
	})
	if err := store.SaveState(st); err != nil {
		t.Fatal(err)
	}

	now := time.Now().UTC()
	deps := okDoctorDeps(now)
	calls := 0
	deps.health = func(_ context.Context, _ enroll.Authority, _ time.Duration) (*csync.HealthResponse, error) {
		calls++
		if calls == 1 {
			return &csync.HealthResponse{Version: 1, OK: true, TimeHLC: hlc.New(now.UnixMilli(), 0).Uint64()}, nil
		}
		return nil, errors.New("connection refused")
	}
	rep := runDoctor(context.Background(), dir, time.Second, deps)
	if ac := doctorCheckByName(t, rep, "authority_reachability"); ac.Status != doctorWarn || ac.Hint == "" {
		t.Fatalf("expected partial authority warn, got %+v", ac)
	}

	// Kill switch hint when status.json says running in tun mode
	statusBytes, err := json.Marshal(statusReport{
		State:   statusConnected,
		Mode:    "tun",
		PID:     os.Getpid(),
		Running: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(statusFilePath(dir), statusBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	deps.health = func(_ context.Context, _ enroll.Authority, _ time.Duration) (*csync.HealthResponse, error) {
		return nil, errors.New("network unreachable")
	}
	deps.dialTCP = func(_ context.Context, _ string) error {
		return errors.New("network unreachable")
	}
	deps.processAlive = func(int) bool { return true }
	rep = runDoctor(context.Background(), dir, time.Second, deps)
	if ac := doctorCheckByName(t, rep, "authority_reachability"); ac.Status != doctorFail || !strings.Contains(ac.Hint, "kill switch") {
		t.Fatalf("expected kill switch hint on authority, got %+v", ac)
	}
	if ec := doctorCheckByName(t, rep, "entries_reachable"); ec.Status != doctorFail || !strings.Contains(ec.Hint, "kill switch") {
		t.Fatalf("expected kill switch hint on entries, got %+v", ec)
	}
}

func TestDoctorUDPOnlyEntriesSkipped(t *testing.T) {
	cfg := file(entry("awg-1", 20))
	cfg.Paths[0].Transport = "hysteria2"
	cfg.Paths[0].Outbound = json.RawMessage(`{"type":"hysteria2","server":"198.51.100.20","server_port":443}`)
	red := newDoctorRedactor()
	red.addPathConf(cfg)
	c := checkEntriesReachable(context.Background(), cfg, time.Second, false, okDoctorDeps(time.Now()), red)
	if c.Status != doctorSkip || !strings.Contains(c.Detail, "UDP") {
		t.Fatalf("expected UDP skip, got %+v", c)
	}
	if strings.Contains(c.Detail, "198.51.100.20") {
		t.Fatalf("leaked IP in detail: %s", c.Detail)
	}
}

func TestDoctorStateDirPermsUnix(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("unix mode bits")
	}
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil { //nolint:gosec // G302: directory requires execute bit
		t.Fatal(err)
	}
	if err := os.WriteFile(enroll.KeyPath(dir), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if c := checkStateDirPerms(dir); c.Status != doctorOK {
		t.Fatalf("expected ok for 0700/0600, got %+v", c)
	}

	// Permissive file
	if err := os.Chmod(enroll.KeyPath(dir), 0o644); err != nil { //nolint:gosec // G302: intentionally permissive for test
		t.Fatal(err)
	}
	if c := checkStateDirPerms(dir); c.Status != doctorFail || c.Hint == "" {
		t.Fatalf("expected fail for 0644 key, got %+v", c)
	}

	// Permissive dir
	if err := os.Chmod(enroll.KeyPath(dir), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o755); err != nil { //nolint:gosec // G302: intentionally permissive for test
		t.Fatal(err)
	}
	if c := checkStateDirPerms(dir); c.Status != doctorFail || c.Hint == "" {
		t.Fatalf("expected fail for 0755 dir, got %+v", c)
	}

	// Symlink dir
	link := filepath.Join(t.TempDir(), "state-link")
	if err := os.Symlink(dir, link); err != nil {
		t.Fatal(err)
	}
	if c := checkStateDirPerms(link); c.Status != doctorFail || c.Hint == "" {
		t.Fatalf("expected fail for symlink dir, got %+v", c)
	}

	// Missing dir
	missing := filepath.Join(t.TempDir(), "does-not-exist")
	if c := checkStateDirPerms(missing); c.Status != doctorWarn || c.Hint == "" {
		t.Fatalf("expected warn for missing dir, got %+v", c)
	}
}

func TestDoctorCLIFlagsAndJSON(t *testing.T) {
	stubHostDoctorProbes(t)
	dir := t.TempDir()
	var stdout, stderr bytes.Buffer
	code := dispatch([]string{"doctor", "--state-dir", dir, "--timeout", "100ms", "--json"}, &stdout, &stderr)
	if code != 1 {
		t.Fatalf("expected exit 1 on unenrolled state, got %d stderr=%s stdout=%s", code, stderr.String(), stdout.String())
	}
	var rep doctorReport
	if err := json.Unmarshal(stdout.Bytes(), &rep); err != nil {
		t.Fatalf("invalid json stdout=%q err=%v", stdout.String(), err)
	}
	if rep.OK || rep.Summary.Fail == 0 || len(rep.Checks) == 0 {
		t.Fatalf("unexpected report: %+v", rep)
	}

	// Positional args rejected
	stdout.Reset()
	stderr.Reset()
	if code := dispatch([]string{"doctor", "extra"}, &stdout, &stderr); code == 0 {
		t.Fatal("expected error for positional argument")
	}

	// Non-positive timeout rejected
	stdout.Reset()
	stderr.Reset()
	if code := dispatch([]string{"doctor", "--timeout", "0s"}, &stdout, &stderr); code == 0 {
		t.Fatal("expected error for zero timeout")
	}
}

func TestDoctorLocalRules(t *testing.T) {
	dir, _, _, _ := setupDoctorEnrolledDir(t, 44)
	now := time.Now().UTC()

	// Without --rules, local_rules check is omitted.
	repNoRules := runDoctor(context.Background(), dir, time.Second, okDoctorDeps(now))
	for _, c := range repNoRules.Checks {
		if c.Name == "local_rules" {
			t.Fatalf("unexpected local_rules check when --rules not given: %+v", c)
		}
	}

	rulesDir := t.TempDir()
	validPath := filepath.Join(rulesDir, "secret-rules.json")
	if err := os.WriteFile(validPath, []byte(`{
		"version": 1,
		"rules": [
			{"id": "my-secret-rule", "domain_suffix": ["internal.secret.example"], "ip_cidr": ["192.0.2.0/24"], "action": "direct"},
			{"id": "fallback-tunnel", "ip_cidr": ["0.0.0.0/0"], "action": "tunnel"}
		]
	}`), 0o600); err != nil {
		t.Fatal(err)
	}

	// Pin the Linux `up` profile: on Windows the same direct rule is
	// (correctly) a warning, which is asserted separately below.
	deps := okDoctorDeps(now)
	deps.rulesFile = validPath
	deps.goos = "linux"
	rep := runDoctor(context.Background(), dir, time.Second, deps)
	rc := doctorCheckByName(t, rep, "local_rules")
	if rc.Status != doctorOK {
		t.Fatalf("expected local_rules ok, got %+v", rc)
	}
	for _, want := range []string{"version=1", "rules=2", "direct=1", "tunnel=1", "domains=1", "cidrs=2"} {
		if !strings.Contains(rc.Detail, want) {
			t.Fatalf("local_rules detail missing %q: %s", want, rc.Detail)
		}
	}
	for _, forbidden := range []string{"my-secret-rule", "fallback-tunnel", "internal.secret.example", "192.0.2.0/24", validPath, "secret-rules.json"} {
		if strings.Contains(rc.Detail, forbidden) {
			t.Fatalf("local_rules leaked %q: %s", forbidden, rc.Detail)
		}
	}

	// Windows warns on direct rules without leaking rule IDs or CIDRs.
	winCheck := evaluateLocalRules(validPath, "windows")
	if winCheck.Status != doctorWarn || winCheck.Hint == "" {
		t.Fatalf("expected windows warn for direct rule, got %+v", winCheck)
	}
	for _, forbidden := range []string{"my-secret-rule", "192.0.2.0/24", validPath} {
		if strings.Contains(winCheck.Detail, forbidden) {
			t.Fatalf("windows local_rules leaked %q: %s", forbidden, winCheck.Detail)
		}
	}

	// Windows accepts tunnel-only rules.
	tunOnlyPath := filepath.Join(rulesDir, "tunnel-only.json")
	if err := os.WriteFile(tunOnlyPath, []byte(`{
		"version": 1,
		"rules": [{"id": "t1", "ip_cidr": ["0.0.0.0/0"], "action": "tunnel"}]
	}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := evaluateLocalRules(tunOnlyPath, "windows"); got.Status != doctorOK {
		t.Fatalf("expected windows ok for tunnel-only rule, got %+v", got)
	}

	// Linux warns on direct IPv6 CIDRs without leaking rule ID or CIDR.
	v6Path := filepath.Join(rulesDir, "v6.json")
	if err := os.WriteFile(v6Path, []byte(`{
		"version": 1,
		"rules": [{"id": "secret-v6-id", "ip_cidr": ["2001:db8::/32"], "action": "direct"}]
	}`), 0o600); err != nil {
		t.Fatal(err)
	}
	linCheck := evaluateLocalRules(v6Path, "linux")
	if linCheck.Status != doctorWarn || linCheck.Hint == "" || !strings.Contains(linCheck.Detail, "IPv6") {
		t.Fatalf("expected linux IPv6 warn, got %+v", linCheck)
	}
	for _, forbidden := range []string{"secret-v6-id", "2001:db8::/32", v6Path} {
		if strings.Contains(linCheck.Detail, forbidden) {
			t.Fatalf("linux IPv6 local_rules leaked %q: %s", forbidden, linCheck.Detail)
		}
	}

	// Direct delegation to engine.ValidateLocalRules: a config with zero
	// DirectMark must warn even when GOOS is not Windows.
	zeroMarkCfg := defaultUpTUNConfig("linux")
	zeroMarkCfg.GeoSplit.DirectMark = 0
	if got := evaluateLocalRulesForTUN(validPath, zeroMarkCfg, "linux"); got.Status != doctorWarn {
		t.Fatalf("expected warn when DirectMark is 0, got %+v", got)
	}

	// Invalid file fails with hint and redacted IP.
	badPath := filepath.Join(rulesDir, "bad-rules.json")
	if err := os.WriteFile(badPath, []byte(`{"version":1,"rules":[{"action":"direct","ip_cidr":["0.0.0.0/0"]}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	deps.rulesFile = badPath
	repBad := runDoctor(context.Background(), dir, time.Second, deps)
	if repBad.OK {
		t.Fatalf("expected report fail for invalid rules file")
	}
	badC := doctorCheckByName(t, repBad, "local_rules")
	if badC.Status != doctorFail || badC.Hint == "" {
		t.Fatalf("expected local_rules fail with hint, got %+v", badC)
	}
	if strings.Contains(badC.Detail, "0.0.0.0") || strings.Contains(badC.Detail, badPath) {
		t.Fatalf("invalid local_rules leaked IP or path: %s", badC.Detail)
	}

	// Missing file fails without leaking file path.
	missingPath := filepath.Join(rulesDir, "private-missing.json")
	deps.rulesFile = missingPath
	repMiss := runDoctor(context.Background(), dir, time.Second, deps)
	missC := doctorCheckByName(t, repMiss, "local_rules")
	if missC.Status != doctorFail || missC.Hint == "" || strings.Contains(missC.Detail, "private-missing.json") {
		t.Fatalf("unexpected missing local_rules check: %+v", missC)
	}

	// CLI --rules flag wiring.
	var stdout, stderr bytes.Buffer
	_ = dispatch([]string{"doctor", "--state-dir", dir, "--rules", badPath, "--timeout", "100ms", "--json"}, &stdout, &stderr)
	var cliRep doctorReport
	if err := json.Unmarshal(stdout.Bytes(), &cliRep); err != nil {
		t.Fatalf("invalid json stdout=%q err=%v", stdout.String(), err)
	}
	if got := doctorCheckByName(t, cliRep, "local_rules"); got.Status != doctorFail {
		t.Fatalf("cli local_rules=%+v, want fail", got)
	}
}

func TestDoctorAndStatusCLIEnrolledNoSecrets(t *testing.T) {
	stubHostDoctorProbes(t)
	dir, f, auth, tok := setupDoctorEnrolledDir(t, 42)
	key, err := enroll.LoadKey(dir)
	if err != nil {
		t.Fatal(err)
	}

	// Bind and immediately close a loopback port so default doctor probes fail
	// fast offline (ECONNREFUSED) without touching any external network.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closedAddr := ln.Addr().String()
	_ = ln.Close()

	store := enroll.NewStore(dir)
	st, err := store.LoadState()
	if err != nil {
		t.Fatal(err)
	}
	auth.URL = "https://" + closedAddr + "/v1?token=should-never-appear"
	st.Authorities = []enroll.Authority{auth}
	if err := store.SaveState(st); err != nil {
		t.Fatal(err)
	}

	rulesPath := filepath.Join(t.TempDir(), "secret-cli-rules.json")
	if err := os.WriteFile(rulesPath, []byte(`{
		"version": 1,
		"rules": [
			{"id": "cli-secret-rule", "domain_suffix": ["private.secret.example"], "ip_cidr": ["192.0.2.0/24"], "action": "direct"}
		]
	}`), 0o600); err != nil {
		t.Fatal(err)
	}

	var docOut, docErr bytes.Buffer
	_ = dispatch([]string{"doctor", "--state-dir", dir, "--rules", rulesPath, "--timeout", "200ms", "--json"}, &docOut, &docErr)
	var docRep doctorReport
	if err := json.Unmarshal(docOut.Bytes(), &docRep); err != nil {
		t.Fatalf("invalid doctor --json output %q: %v", docOut.String(), err)
	}

	var statOut, statErr bytes.Buffer
	if code := dispatch([]string{"status", "--state-dir", dir, "--json"}, &statOut, &statErr); code != 0 {
		t.Fatalf("status --json exit %d: %s", code, statErr.String())
	}
	var statRep statusReport
	if err := json.Unmarshal(statOut.Bytes(), &statRep); err != nil {
		t.Fatalf("invalid status --json output %q: %v", statOut.String(), err)
	}

	forbidden := []string{
		tok,
		hex.EncodeToString(key.Private[:]),
		hex.EncodeToString(key.Public[:]),
		hex.EncodeToString(f.netID[:]),
		hex.EncodeToString(f.deviceID),
		auth.URL,
		auth.PinKey,
		auth.PinID,
		"/v1?token",
		"198.51.100.42",
		"www.example.com",
		"should-never-appear",
		"cli-secret-rule",
		"private.secret.example",
		"192.0.2.0/24",
		rulesPath,
		"secret-cli-rules.json",
	}
	for label, out := range map[string]string{
		"doctor --json": docOut.String(),
		"status --json": statOut.String(),
	} {
		for _, s := range forbidden {
			if strings.Contains(out, s) {
				t.Fatalf("%s leaked forbidden value %q:\n%s", label, s, out)
			}
		}
	}
	// status --json shows scheme://host:port only; doctor --json redacts
	// authority host and port completely (docs/CLIENT.md §12.4).
	wantStatus := "https://" + closedAddr
	if !strings.Contains(statOut.String(), wantStatus) {
		t.Fatalf("status --json does not show the redacted authority %q:\n%s", wantStatus, statOut.String())
	}
	_, closedPort, err := net.SplitHostPort(closedAddr)
	if err != nil {
		t.Fatal(err)
	}
	for _, forbidden := range []string{wantStatus, closedAddr, "127.0.0.1", ":" + closedPort} {
		if strings.Contains(docOut.String(), forbidden) {
			t.Fatalf("doctor --json leaked authority address component %q:\n%s", forbidden, docOut.String())
		}
	}
}

func TestDoctorDNSResolution(t *testing.T) {
	dir, _, _, _ := setupDoctorEnrolledDir(t, 55)
	now := time.Now().UTC()

	// Disabled lookupHost skips cleanly.
	deps := okDoctorDeps(now)
	deps.lookupHost = nil
	rep := runDoctor(context.Background(), dir, time.Second, deps)
	if c := doctorCheckByName(t, rep, "dns_resolution"); c.Status != doctorSkip {
		t.Fatalf("expected skip when lookupHost is nil, got %+v", c)
	}

	// First host fails, second succeeds -> ok (DNS works overall).
	deps = okDoctorDeps(now)
	calls := 0
	deps.lookupHost = func(_ context.Context, _ string) ([]string, error) {
		calls++
		if calls == 1 {
			return nil, errors.New("temporary failure")
		}
		return []string{"192.0.2.5"}, nil
	}
	rep = runDoctor(context.Background(), dir, time.Second, deps)
	c := doctorCheckByName(t, rep, "dns_resolution")
	if c.Status != doctorOK || calls != 2 {
		t.Fatalf("expected ok after fallback host (calls=%d), got %+v", calls, c)
	}
	for _, host := range doctorDNSProbeHosts {
		if strings.Contains(c.Detail, host) {
			t.Fatalf("dns_resolution detail leaked probe host %q: %s", host, c.Detail)
		}
	}

	// All hosts fail with net.DNSError containing private server IP & hostname -> fail, redacted, plain hint.
	deps = okDoctorDeps(now)
	deps.lookupHost = func(_ context.Context, host string) ([]string, error) {
		return nil, &net.DNSError{
			Err:       "read udp 192.0.2.10:54321->198.51.100.53:53: i/o timeout",
			Name:      host,
			Server:    "198.51.100.53:53",
			IsTimeout: true,
		}
	}
	rep = runDoctor(context.Background(), dir, time.Second, deps)
	if rep.OK {
		t.Fatal("expected overall fail when DNS fails")
	}
	c = doctorCheckByName(t, rep, "dns_resolution")
	if c.Status != doctorFail || c.Hint == "" || !strings.Contains(c.Detail, "timed out") {
		t.Fatalf("expected dns timeout fail with hint, got %+v", c)
	}
	if strings.Contains(c.Hint, "[REDACTED") {
		t.Fatalf("dns hint unexpectedly redacted: %s", c.Hint)
	}
	for _, forbidden := range append([]string{"192.0.2.10", "198.51.100.53"}, doctorDNSProbeHosts...) {
		if strings.Contains(c.Detail, forbidden) || strings.Contains(c.Hint, forbidden) {
			t.Fatalf("dns_resolution leaked %q: %+v", forbidden, c)
		}
	}

	// Generic error containing IP and hostname is redacted.
	deps = okDoctorDeps(now)
	deps.lookupHost = func(_ context.Context, host string) ([]string, error) {
		return nil, fmt.Errorf("lookup %s on 203.0.113.53:53: connection refused", host)
	}
	rep = runDoctor(context.Background(), dir, time.Second, deps)
	c = doctorCheckByName(t, rep, "dns_resolution")
	if c.Status != doctorFail {
		t.Fatalf("expected fail, got %+v", c)
	}
	for _, forbidden := range append([]string{"203.0.113.53"}, doctorDNSProbeHosts...) {
		if strings.Contains(c.Detail, forbidden) {
			t.Fatalf("dns_resolution leaked %q: %+v", forbidden, c)
		}
	}

	// Empty answer counts as DNS failure.
	deps = okDoctorDeps(now)
	deps.lookupHost = func(_ context.Context, _ string) ([]string, error) {
		return nil, nil
	}
	rep = runDoctor(context.Background(), dir, time.Second, deps)
	if c := doctorCheckByName(t, rep, "dns_resolution"); c.Status != doctorFail || !strings.Contains(c.Detail, "empty") {
		t.Fatalf("expected fail on empty DNS answer, got %+v", c)
	}

	// When a conflicting VPN is warned, the DNS hint points to it.
	deps = okDoctorDeps(now)
	deps.checkVPNConflict = func(context.Context, bool) doctorCheck {
		return doctorCheck{Name: "vpn_conflict", Status: doctorWarn, Detail: "another VPN or proxy interface (tun0) owns the IPv4 default route"}
	}
	deps.lookupHost = func(_ context.Context, _ string) ([]string, error) {
		return nil, &net.DNSError{Err: "no such host", IsNotFound: true}
	}
	rep = runDoctor(context.Background(), dir, time.Second, deps)
	c = doctorCheckByName(t, rep, "dns_resolution")
	if c.Status != doctorFail || !strings.Contains(c.Hint, "another VPN") {
		t.Fatalf("expected VPN conflict hint on DNS fail, got %+v", c)
	}

	// When kill switch is likely active, DNS hint mentions kill switch / meshvpn down.
	statusBytes, err := json.Marshal(statusReport{
		State:   statusConnected,
		Mode:    "tun",
		PID:     os.Getpid(),
		Running: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(statusFilePath(dir), statusBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	deps.processAlive = func(int) bool { return true }
	rep = runDoctor(context.Background(), dir, time.Second, deps)
	c = doctorCheckByName(t, rep, "dns_resolution")
	if c.Status != doctorFail || !strings.Contains(c.Hint, "kill switch") {
		t.Fatalf("expected kill switch hint on DNS fail, got %+v", c)
	}
}

package main

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"meshvpn.local/client/agent"
	"meshvpn.local/client/enroll"
	"meshvpn.local/client/pathconf"
	"meshvpn.local/core/bundle"
	"meshvpn.local/core/hlc"
	"meshvpn.local/core/path"
)

func TestStatusMissingFile(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	var out, errBuf bytes.Buffer
	if code := dispatch([]string{"status", "--json", "--state-dir", dir}, &out, &errBuf); code != 0 {
		t.Fatalf("exit %d: %s", code, errBuf.String())
	}
	var got statusReport
	if err := json.Unmarshal(out.Bytes(), &got); err != nil {
		t.Fatalf("decode: %v\n%s", err, out.String())
	}
	if got.State != statusStopped || got.Running || got.UptimeSeconds != 0 || got.Server != "" || got.Transport != "" || got.LastError != "" {
		t.Fatalf("unexpected report: %+v", got)
	}
	// Ensure required keys are always present in JSON output.
	var raw map[string]any
	if err := json.Unmarshal(out.Bytes(), &raw); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"state", "running", "server", "transport", "uptime_seconds", "last_error"} {
		if _, ok := raw[k]; !ok {
			t.Fatalf("missing key %q in %s", k, out.String())
		}
	}
}

func TestStatusCorruptFile(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(statusFilePath(dir), []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	var out, errBuf bytes.Buffer
	if code := dispatch([]string{"status", "--json", "--state-dir", dir}, &out, &errBuf); code == 0 {
		t.Fatalf("expected non-zero exit, got stdout=%s", out.String())
	}
}

func TestStatusLiveAndStalePID(t *testing.T) {
	dir := t.TempDir()
	start := time.Date(2026, 12, 22, 10, 0, 0, 0, time.UTC)
	rep := statusReport{
		State:     statusConnected,
		Mode:      "tun",
		PID:       4242,
		Running:   true,
		StartedAt: start,
		UpdatedAt: start.Add(10 * time.Second),
		PathID:    "p1",
		Server:    "entry-a",
		Exit:      "exit-b",
		Transport: pathconf.TrRealityVision,
		PathState: "healthy",
		LastError: "transient reload error",
		BundleSeq: 7,
	}
	b, err := json.Marshal(rep)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(statusFilePath(dir), b, 0o600); err != nil {
		t.Fatal(err)
	}

	// Alive PID computes uptime from StartedAt.
	live, err := readStatus(dir, start.Add(125*time.Second), func(int) bool { return true })
	if err != nil {
		t.Fatal(err)
	}
	if !live.Running || live.State != statusConnected || live.UptimeSeconds != 125 {
		t.Fatalf("live: %+v", live)
	}

	// Dead PID reports stopped, uptime 0, preserves last_error.
	stale, err := readStatus(dir, start.Add(125*time.Second), func(int) bool { return false })
	if err != nil {
		t.Fatal(err)
	}
	if stale.Running || stale.State != statusStopped || stale.UptimeSeconds != 0 || stale.LastError != "transient reload error" {
		t.Fatalf("stale: %+v", stale)
	}
}

func TestStatusWriterNoSecretsAndLifecycle(t *testing.T) {
	dir := t.TempDir()
	const (
		fakeIP     = "198.51.100.77"
		fakeSNI    = "decoy.example.invalid"
		fakeUUID   = "00000000-0000-4000-8000-000000000001"
		fakePubKey = "FAKE_REALITY_PUBLIC_KEY_MATERIAL"
		fakeShort  = "deadbeefcafebabe"
		fakePass   = "SUPER_SECRET_PASSWORD_123"
		fakePath   = "/secret-xhttp-path"
		fakeDetail = "dial tcp 198.51.100.77:443: i/o timeout"
	)
	ob, _ := json.Marshal(map[string]any{
		"type":        "vless",
		"server":      fakeIP,
		"server_port": 443,
		"uuid":        fakeUUID,
		"flow":        "xtls-rprx-vision",
		"password":    fakePass,
		"tls": map[string]any{
			"enabled":     true,
			"server_name": fakeSNI,
			"reality": map[string]any{
				"enabled":    true,
				"public_key": fakePubKey,
				"short_id":   fakeShort,
			},
		},
		"transport": map[string]any{
			"path": fakePath,
		},
	})
	inner, _ := json.Marshal(map[string]any{
		"type":     "socks",
		"server":   "203.0.113.9",
		"password": fakePass,
	})
	cfg := &pathconf.File{
		Version: pathconf.Version,
		Paths: []pathconf.Entry{{
			ID:        "p-entry-a",
			Entry:     "entry-a",
			Exit:      "exit-b",
			Transport: pathconf.TrRealityVision,
			PriorMS:   50,
			Outbound:  ob,
			Inner:     inner,
		}},
	}

	now := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	sw := newStatusWriter(dir, "tun", cfg, 3, quietLog())
	sw.now = func() time.Time { return now }
	sw.rep.StartedAt = now

	// Check initial mode and file permissions (0600 on Unix; Windows uses ACLs).
	fi, err := os.Stat(statusFilePath(dir))
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600 {
		t.Fatalf("status.json mode = %o, want 0600", fi.Mode().Perm())
	}

	// Hook an agent with one path; verify starting -> connecting -> connected.
	kc := path.DefaultConfig()
	a := agent.New(agent.Config{Kernel: &kc, TickInterval: kc.TickInterval}, cfg.Candidates())
	sw.setAgent(a)
	sw.refresh()

	// Note a failed transition carrying a raw IP in Detail: Detail must NOT leak.
	sw.noteTransition(path.Transition{
		Path:   "p-entry-a",
		From:   path.Healthy,
		To:     path.Failed,
		Reason: path.ReasonDialFailed,
		Detail: fakeDetail,
	})

	now = now.Add(42 * time.Second)
	sw.setError("geo-split reload:\tbad cidr")

	// Read back via `meshvpn status --json`.
	var out, errBuf bytes.Buffer
	if code := dispatch([]string{"status", "--json", "--state-dir", dir}, &out, &errBuf); code != 0 {
		t.Fatalf("status exit %d: %s", code, errBuf.String())
	}
	raw := out.String()
	for _, secret := range []string{fakeIP, "203.0.113.9", fakeSNI, fakeUUID, fakePubKey, fakeShort, fakePass, fakePath} {
		if strings.Contains(raw, secret) {
			t.Fatalf("secret %q leaked in status --json:\n%s", secret, raw)
		}
	}

	var got statusReport
	if err := json.Unmarshal(out.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if !got.Running || got.Server != "entry-a" || got.Exit != "exit-b" || got.Transport != pathconf.TrRealityVision {
		t.Fatalf("unexpected report: %+v", got)
	}
	if got.BundleSeq != 3 || got.LastError != "geo-split reload: bad cidr" {
		t.Fatalf("unexpected metadata: %+v", got)
	}

	// Verify human output.
	out.Reset()
	if code := dispatch([]string{"status", "--state-dir", dir}, &out, &errBuf); code != 0 {
		t.Fatalf("human status exit %d: %s", code, errBuf.String())
	}
	human := out.String()
	for _, want := range []string{"state: connecting", "server: entry-a -> exit-b", "transport: reality-vision", "last_error: geo-split reload: bad cidr"} {
		if !strings.Contains(human, want) {
			t.Fatalf("human output missing %q:\n%s", want, human)
		}
	}

	// Clean finish vs error finish.
	sw.finish(nil)
	stopped, err := readStatus(dir, now, processAlive)
	if err != nil {
		t.Fatal(err)
	}
	if stopped.Running || stopped.State != statusStopped || stopped.UptimeSeconds != 0 {
		t.Fatalf("stopped: %+v", stopped)
	}

	sw.finish(errors.New("nft failed"))
	errored, err := readStatus(dir, now, processAlive)
	if err != nil {
		t.Fatal(err)
	}
	if errored.Running || errored.State != statusError || errored.LastError != "nft failed" {
		t.Fatalf("errored: %+v", errored)
	}
}

func TestNoteTransitionOmitsDetail(t *testing.T) {
	dir := t.TempDir()
	sw := newStatusWriter(dir, "tun", nil, 0, quietLog())
	sw.noteTransition(path.Transition{
		Path:   "p1",
		To:     path.Failed,
		Reason: path.ReasonDialFailed,
		Detail: "connect 198.51.100.12:443 refused",
	})
	rep, err := readStatus(dir, time.Now().UTC(), func(int) bool { return true })
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(rep.LastError, "198.51.100.12") {
		t.Fatalf("IP leaked in last_error: %q", rep.LastError)
	}
	if rep.LastError != "path p1 failed: "+string(path.ReasonDialFailed) {
		t.Fatalf("last_error = %q", rep.LastError)
	}
}

func TestNoteTransitionRecordsPrevPrimaryAfterFailover(t *testing.T) {
	dir := t.TempDir()
	sw := newStatusWriter(dir, "proxy", nil, 0, quietLog())
	sw.rep.PathID = "p-b"
	sw.prevPathID = "p-a"

	// Backup failure that was never the previous primary is ignored.
	sw.noteTransition(path.Transition{Path: "p-c", To: path.Failed, Reason: path.ReasonProbeFailed})
	if rep, err := readStatus(dir, time.Now().UTC(), func(int) bool { return true }); err != nil || rep.LastError != "" {
		t.Fatalf("unexpected error for unrelated path: %+v %v", rep, err)
	}

	// Former primary failing right after switching on Suspect is recorded once.
	sw.noteTransition(path.Transition{
		Path:   "p-a",
		From:   path.Suspect,
		To:     path.Failed,
		Reason: path.ReasonDialFailed,
		Detail: "dial 198.51.100.12:443 refused",
	})
	rep, err := readStatus(dir, time.Now().UTC(), func(int) bool { return true })
	if err != nil {
		t.Fatal(err)
	}
	if rep.LastError != "path p-a failed: "+string(path.ReasonDialFailed) {
		t.Fatalf("last_error = %q", rep.LastError)
	}
	if sw.prevPathID != "" {
		t.Fatalf("prevPathID not cleared: %q", sw.prevPathID)
	}
}

func TestDeriveStatus(t *testing.T) {
	cases := []struct {
		name     string
		infos    []path.Info
		primary  path.PathID
		wantSt   string
		wantPath path.PathID
	}{
		{
			name:   "empty",
			wantSt: statusNoPath,
		},
		{
			name:     "primary healthy verified",
			infos:    []path.Info{{Path: "a", State: path.Healthy, Verified: true}},
			primary:  "a",
			wantSt:   statusConnected,
			wantPath: "a",
		},
		{
			name:     "primary healthy unverified",
			infos:    []path.Info{{Path: "a", State: path.Healthy, Verified: false}},
			primary:  "a",
			wantSt:   statusConnecting,
			wantPath: "a",
		},
		{
			name:     "primary suspect",
			infos:    []path.Info{{Path: "a", State: path.Suspect, Verified: true}},
			primary:  "a",
			wantSt:   statusDegraded,
			wantPath: "a",
		},
		{
			name: "primary failed with healthy backup",
			infos: []path.Info{
				{Path: "a", State: path.Failed},
				{Path: "b", State: path.Healthy, Verified: true},
			},
			primary:  "a",
			wantSt:   statusConnecting,
			wantPath: "b",
		},
		{
			name: "all failed",
			infos: []path.Info{
				{Path: "a", State: path.Failed},
				{Path: "b", State: path.Failed},
			},
			primary:  "a",
			wantSt:   statusNoPath,
			wantPath: "a",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			st, sel := deriveStatus(tc.infos, tc.primary)
			var gotPath path.PathID
			if sel != nil {
				gotPath = sel.Path
			}
			if st != tc.wantSt || gotPath != tc.wantPath {
				t.Fatalf("got (%q, %q), want (%q, %q)", st, gotPath, tc.wantSt, tc.wantPath)
			}
		})
	}
}

func TestStatusSoftExpiryLifecycleAndClear(t *testing.T) {
	dir := t.TempDir()
	var logBuf bytes.Buffer
	log := slog.New(slog.NewJSONHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelInfo}))
	t0 := time.Now().UTC().Add(-15 * time.Minute).Truncate(time.Second)
	sw := newStatusWriter(dir, "tun", nil, 5, log)
	sw.now = func() time.Time { return t0 }
	sw.rep.StartedAt = t0
	sw.setBundleMeta(5, t0.Add(10*time.Minute))

	// Before soft expiry: no warning, omitted from JSON.
	rep, err := readStatus(dir, t0.Add(5*time.Minute), func(int) bool { return true })
	if err != nil {
		t.Fatal(err)
	}
	if rep.BundleSoftExpired || rep.Warning != "" {
		t.Fatalf("unexpected early warning: %+v", rep)
	}

	// Passing soft expiry while running: warns once on transition.
	now := t0.Add(11 * time.Minute)
	sw.now = func() time.Time { return now }
	sw.setState(statusConnected)
	sw.setState(statusConnected)
	if got := strings.Count(logBuf.String(), softExpiryWarning); got != 1 {
		t.Fatalf("warning log count = %d, want 1:\n%s", got, logBuf.String())
	}

	var out, errBuf bytes.Buffer
	if code := dispatch([]string{"status", "--json", "--state-dir", dir}, &out, &errBuf); code != 0 {
		t.Fatalf("status --json exit %d: %s", code, errBuf.String())
	}
	if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
		t.Fatal(err)
	}
	if !rep.BundleSoftExpired || rep.Warning != softExpiryWarning {
		t.Fatalf("expected soft-expiry warning in JSON: %+v", rep)
	}

	out.Reset()
	if code := dispatch([]string{"status", "--state-dir", dir}, &out, &errBuf); code != 0 {
		t.Fatalf("status exit %d: %s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "warning: "+softExpiryWarning) {
		t.Fatalf("human output missing warning:\n%s", out.String())
	}

	// Stopped readStatus still flags expired bundle_soft_expiry_at.
	sw.finish(nil)
	stopped, err := readStatus(dir, t0.Add(20*time.Minute), func(int) bool { return false })
	if err != nil {
		t.Fatal(err)
	}
	if stopped.Running || !stopped.BundleSoftExpired || stopped.Warning != softExpiryWarning {
		t.Fatalf("stopped expired status: %+v", stopped)
	}

	// Installing a newer bundle clears the warning.
	sw.setBundleMeta(6, now.Add(24*time.Hour))
	fresh, err := readStatus(dir, now, func(int) bool { return true })
	if err != nil {
		t.Fatal(err)
	}
	if fresh.BundleSeq != 6 || fresh.BundleSoftExpired || fresh.Warning != "" {
		t.Fatalf("expected cleared warning after fresh bundle: %+v", fresh)
	}
}

func TestStatusStateFallbackSoftExpiry(t *testing.T) {
	dir := t.TempDir()
	now := time.Now().UTC()
	past := hlc.New(now.Add(-2*time.Hour).UnixMilli(), 0).Uint64()
	st := &enroll.State{
		Version:   1,
		NetworkID: strings.Repeat("a", 64),
		DeviceID:  hex.EncodeToString([]byte("dev1")),
		Bundle: &enroll.BundleMeta{
			Seq:        9,
			BundleHash: strings.Repeat("b", 64),
			ChainHead:  strings.Repeat("c", 64),
			ChainPath:  []string{strings.Repeat("c", 64)},
			Created:    hlc.New(now.Add(-26*time.Hour).UnixMilli(), 0).Uint64(),
			NotAfter:   past,
			UpdatedAt:  now.Add(-26 * time.Hour).Format(time.RFC3339),
		},
	}
	if err := enroll.NewStore(dir).SaveState(st); err != nil {
		t.Fatal(err)
	}
	rep := statusReport{State: statusStopped}
	applyStateSoftExpiry(dir, &rep, now)
	if !rep.BundleSoftExpired || rep.Warning != softExpiryWarning || rep.BundleSeq != 9 {
		t.Fatalf("expected state fallback soft-expiry warning, got %+v", rep)
	}
}

func TestSoftExpiryAtPrefersEarlierBound(t *testing.T) {
	created := time.Date(2026, 12, 22, 10, 0, 0, 0, time.UTC)
	notAfter := created.Add(24 * time.Hour)
	v := &bundle.Verified{
		Bundle: &bundle.NetworkBundle{
			Created:  hlc.New(created.UnixMilli(), 0).Uint64(),
			NotAfter: hlc.New(notAfter.UnixMilli(), 0).Uint64(),
		},
		View: &bundle.ClientView{
			Tactics: bundle.Tactics{SoftExpiryMs: 6 * 3600 * 1000},
		},
	}
	if got, want := enroll.SoftExpiryAt(v), created.Add(6*time.Hour); !got.Equal(want) {
		t.Fatalf("SoftExpiryAt = %v, want %v", got, want)
	}
	v.View.Tactics.SoftExpiryMs = 48 * 3600 * 1000
	if got := enroll.SoftExpiryAt(v); !got.Equal(notAfter) {
		t.Fatalf("SoftExpiryAt = %v, want NotAfter %v", got, notAfter)
	}
}

func TestStatusClearErrorPrefix(t *testing.T) {
	dir := t.TempDir()
	sw := newStatusWriter(dir, "tun", nil, 0, quietLog())
	sw.setError("path p1 failed: dial")
	sw.clearErrorPrefix("geo-split reload: ")
	rep, err := readStatus(dir, time.Now().UTC(), func(int) bool { return true })
	if err != nil {
		t.Fatal(err)
	}
	if rep.LastError != "path p1 failed: dial" {
		t.Fatalf("unrelated error was cleared: %q", rep.LastError)
	}
	sw.setError("geo-split reload: bad cidr")
	sw.clearErrorPrefix("geo-split reload: ")
	rep, err = readStatus(dir, time.Now().UTC(), func(int) bool { return true })
	if err != nil {
		t.Fatal(err)
	}
	if rep.LastError != "" {
		t.Fatalf("matching prefix error was not cleared: %q", rep.LastError)
	}
}

func TestRetryStatusIO(t *testing.T) {
	errTransient := errors.New("sharing violation")
	errFatal := errors.New("not found")
	isTransient := func(err error) bool { return errors.Is(err, errTransient) }

	t.Run("succeeds immediately", func(t *testing.T) {
		calls, sleeps := 0, 0
		got, err := retryStatusIO(func() (string, error) {
			calls++
			return "ok", nil
		}, isTransient, func(time.Duration) { sleeps++ })
		if err != nil || got != "ok" || calls != 1 || sleeps != 0 {
			t.Fatalf("got=(%q, %v) calls=%d sleeps=%d", got, err, calls, sleeps)
		}
	})

	t.Run("retries transient error until success", func(t *testing.T) {
		calls, sleeps := 0, 0
		got, err := retryStatusIO(func() (string, error) {
			calls++
			if calls < 3 {
				return "", errTransient
			}
			return "recovered", nil
		}, isTransient, func(d time.Duration) {
			if d <= 0 {
				t.Errorf("sleep duration = %v, want > 0", d)
			}
			sleeps++
		})
		if err != nil || got != "recovered" || calls != 3 || sleeps != 2 {
			t.Fatalf("got=(%q, %v) calls=%d sleeps=%d", got, err, calls, sleeps)
		}
	})

	t.Run("stops immediately on non-retryable error", func(t *testing.T) {
		calls, sleeps := 0, 0
		_, err := retryStatusIO(func() (string, error) {
			calls++
			return "", errFatal
		}, isTransient, func(time.Duration) { sleeps++ })
		if !errors.Is(err, errFatal) || calls != 1 || sleeps != 0 {
			t.Fatalf("err=%v calls=%d sleeps=%d", err, calls, sleeps)
		}
	})

	t.Run("gives up after bounded retries", func(t *testing.T) {
		calls, sleeps := 0, 0
		_, err := retryStatusIO(func() (string, error) {
			calls++
			return "", errTransient
		}, isTransient, func(time.Duration) { sleeps++ })
		wantCalls := len(statusRetryDelays) + 1
		if !errors.Is(err, errTransient) || calls != wantCalls || sleeps != len(statusRetryDelays) {
			t.Fatalf("err=%v calls=%d (want %d) sleeps=%d (want %d)", err, calls, wantCalls, sleeps, len(statusRetryDelays))
		}
	})
}

func TestWriteStatusAtomicReplacesWithoutTempLeftovers(t *testing.T) {
	dir := t.TempDir()
	path := statusFilePath(dir)
	if err := writeStatusAtomic(path, []byte(`{"state":"starting"}`)); err != nil {
		t.Fatalf("first write: %v", err)
	}
	if err := writeStatusAtomic(path, []byte(`{"state":"connected"}`)); err != nil {
		t.Fatalf("second write: %v", err)
	}
	got, err := readStatusFile(path)
	if err != nil {
		t.Fatalf("readStatusFile: %v", err)
	}
	if string(got) != `{"state":"connected"}` {
		t.Fatalf("got %q, want connected", string(got))
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".status-") {
			t.Fatalf("unexpected temp file left behind: %s", e.Name())
		}
	}
}

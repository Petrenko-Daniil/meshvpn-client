package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"meshvpn.local/client/agent"
	"meshvpn.local/client/pathconf"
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

	// Check initial mode and file permissions (0600).
	fi, err := os.Stat(statusFilePath(dir))
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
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

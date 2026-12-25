package session

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"meshvpn.local/client/platform/linux/sysexec"
	"meshvpn.local/client/platform/windows/netcfg"
	"meshvpn.local/client/platform/windows/wfp"
)

var update = flag.Bool("update", false, "rewrite golden files")

// world records firewall changes and commands in one transcript and keeps
// the firewall state, like the persistent WFP objects.
type world struct {
	log       []string
	installed *wfp.Config
	failCmd   string // a command containing this fails
}

func (w *world) Apply(c wfp.Config) error {
	fs, err := wfp.Plan(c)
	if err != nil {
		return err
	}
	w.log = append(w.log, fmt.Sprintf("wfp apply tun_luid=%#x filters=%d", c.TUNLUID, len(fs)))
	w.installed = &c
	return nil
}

func (w *world) Remove() error {
	w.log = append(w.log, "wfp remove")
	w.installed = nil
	return nil
}

func (w *world) Run(_ context.Context, _ string, name string, args ...string) (string, error) {
	line := sysexec.Call{Name: name, Args: args}.String()
	w.log = append(w.log, line)
	if w.failCmd != "" && strings.Contains(line, w.failCmd) {
		return "", &sysexec.ExitError{Cmd: line, Code: 1, Stderr: "boom"}
	}
	return "", nil
}

func interfaces() ([]netcfg.Interface, error) {
	return []netcfg.Interface{
		{Name: "Wi-Fi", Index: 7, LUID: 0x47000000000001, Up: true, Gateway: netip.MustParseAddr("192.168.1.1"), Metric: 35},
		{Name: "Ethernet", Index: 4, LUID: 0x6000000000002, Up: false, Gateway: netip.MustParseAddr("10.0.0.1"), Metric: 5},
		{Name: "mvtun0", Index: 23, LUID: 0x83000000000003, Up: true},
	}, nil
}

func newSession(t *testing.T, w *world) *Session {
	t.Helper()
	// The world runner is not sysexec.Exec, so a failed route delete falls
	// back to the OS route probe; stub it so tests never query the host.
	t.Cleanup(netcfg.SetRouteAbsentProbe(func(netcfg.Route) (bool, error) { return false, nil }))
	return &Session{
		Runner: w, Firewall: w, Interfaces: interfaces,
		Config: Config{
			App: `C:\Program Files\MeshVPN\meshvpn.exe`,
			Endpoints: []wfp.Endpoint{
				{Addr: netip.MustParseAddr("192.0.2.10"), Port: 443, Proto: "tcp"},
				{Addr: netip.MustParseAddr("192.0.2.10"), Port: 443, Proto: "udp"},
				{Addr: netip.MustParseAddr("198.51.100.20"), Port: 8443, Proto: "tcp"},
			},
			LAN:            []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")},
			InboundReplies: true,
			StateFile:      filepath.Join(t.TempDir(), "state", "routes.json"),
		}.WithDefaults(),
	}
}

func golden(t *testing.T, name string, lines []string) {
	t.Helper()
	got := strings.Join(lines, "\n") + "\n"
	p := filepath.Join("testdata", name)
	if *update {
		if err := os.WriteFile(p, []byte(got), 0o600); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(p) //nolint:gosec // fixed testdata path
	if err != nil {
		t.Fatalf("%v (run with -update)", err)
	}
	if got != string(want) {
		t.Errorf("%s mismatch (run with -update)\n--- got ---\n%s--- want ---\n%s", name, got, want)
	}
}

func TestCleanCycle(t *testing.T) {
	w := &world{}
	s := newSession(t, w)
	ctx := context.Background()
	for _, step := range []func(context.Context) error{s.Lock, s.Attach, s.Detach, s.Unlock} {
		if err := step(ctx); err != nil {
			t.Fatal(err)
		}
	}
	golden(t, "clean_cycle.txt", w.log)
	if w.installed != nil {
		t.Fatal("kill switch left after a clean stop")
	}
	if _, err := os.Stat(s.Config.StateFile); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("state file left: %v", err)
	}
}

// TestCrashThenDown: a process killed after Attach leaves the persistent
// kill switch and the host routes; a new process's Down removes both.
func TestCrashThenDown(t *testing.T) {
	w := &world{}
	s := newSession(t, w)
	ctx := context.Background()
	if err := s.Lock(ctx); err != nil {
		t.Fatal(err)
	}
	if err := s.Attach(ctx); err != nil {
		t.Fatal(err)
	}
	// kill -9: nothing runs. The kill switch is still installed, with the
	// TUN permit (the TUN itself is gone with the process).
	if w.installed == nil || w.installed.TUNLUID != 0x83000000000003 {
		t.Fatalf("kill switch after crash: %+v", w.installed)
	}
	w.log = nil
	if err := Down(ctx, w, w, s.Config.StateFile); err != nil {
		t.Fatal(err)
	}
	golden(t, "down_after_crash.txt", w.log)
	if w.installed != nil {
		t.Fatal("Down left the kill switch")
	}
	// Idempotent: a second Down finds nothing to delete but the firewall.
	w.log = nil
	if err := Down(ctx, w, w, s.Config.StateFile); err != nil {
		t.Fatal(err)
	}
	if strings.Join(w.log, ";") != "ipconfig /flushdns;wfp remove" {
		t.Fatalf("second down: %v", w.log)
	}
}

// TestAttachFailureKeepsKillSwitch: a failed route leaves the kill switch
// (fail-closed) and a state file listing every route Attach meant to add.
func TestAttachFailureKeepsKillSwitch(t *testing.T) {
	w := &world{failCmd: "add route prefix=0.0.0.0/1"}
	s := newSession(t, w)
	ctx := context.Background()
	if err := s.Lock(ctx); err != nil {
		t.Fatal(err)
	}
	if err := s.Attach(ctx); err == nil {
		t.Fatal("attach succeeded")
	}
	if w.installed == nil {
		t.Fatal("kill switch removed on failure")
	}
	st, err := loadState(s.Config.StateFile)
	if err != nil || len(st.Routes) != 4 {
		t.Fatalf("state: %+v %v", st, err)
	}
}

// TestRestartTakesOver: a new Lock over a crashed session's leftovers is a
// single Apply (atomic replacement), never a Remove first.
func TestRestartTakesOver(t *testing.T) {
	w := &world{}
	s := newSession(t, w)
	ctx := context.Background()
	_ = s.Lock(ctx)
	_ = s.Attach(ctx)
	w.log = nil
	s2 := newSession(t, w)
	if err := s2.Lock(ctx); err != nil {
		t.Fatal(err)
	}
	if len(w.log) != 1 || !strings.HasPrefix(w.log[0], "wfp apply tun_luid=0x0") {
		t.Fatalf("take over: %v", w.log)
	}
}

func TestValidate(t *testing.T) {
	c := Config{StateFile: "x"}.WithDefaults()
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	c.DNSAddr = netip.MustParseAddr("198.18.0.2")
	if c.Validate() == nil {
		t.Fatal("DNS on the stack address accepted")
	}
	c = Config{StateFile: "x", Endpoints: []wfp.Endpoint{{Addr: netip.MustParseAddr("2001:db8::1"), Port: 1, Proto: "tcp"}}}.WithDefaults()
	if c.Validate() == nil {
		t.Fatal("IPv6 entry accepted")
	}
	if (Config{}).WithDefaults().Validate() == nil {
		t.Fatal("missing state file accepted")
	}
}

// TestMonitorAppReachesEveryApply: the opt-in monitor permit is part of
// the kill switch at Lock and after Attach (same plan, same transaction).
func TestMonitorAppReachesEveryApply(t *testing.T) {
	w := &world{}
	s := newSession(t, w)
	s.Config.MonitorApp = `C:\Program Files\MeshMon\meshmon.exe`
	ctx := context.Background()
	for i, step := range []func(context.Context) error{s.Lock, s.Attach} {
		if err := step(ctx); err != nil {
			t.Fatal(err)
		}
		if w.installed == nil || w.installed.MonitorApp != s.Config.MonitorApp {
			t.Fatalf("step %d: monitor app not in the applied config: %+v", i, w.installed)
		}
	}
	if newSession(t, &world{}).Config.KillSwitch(0).MonitorApp != "" {
		t.Fatal("monitor app set by default")
	}
}

func TestDownUnlocksOnCorruptState(t *testing.T) {
	w := &world{}
	s := newSession(t, w)
	ctx := context.Background()
	if err := s.Lock(ctx); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(s.Config.StateFile), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(s.Config.StateFile, []byte("{truncated"), 0o600); err != nil {
		t.Fatal(err)
	}
	w.log = nil
	err := Down(ctx, w, w, s.Config.StateFile)
	if err == nil {
		t.Fatal("expected corrupt state error")
	}
	if w.installed != nil {
		t.Fatal("kill switch left installed when state file is corrupt")
	}
	if _, statErr := os.Stat(s.Config.StateFile); statErr != nil {
		t.Fatalf("corrupt state file removed: %v", statErr)
	}
}

func TestDetachKeepsStateOnRouteDeleteFailure(t *testing.T) {
	w := &world{}
	s := newSession(t, w)
	ctx := context.Background()
	if err := s.Lock(ctx); err != nil {
		t.Fatal(err)
	}
	if err := s.Attach(ctx); err != nil {
		t.Fatal(err)
	}
	w.failCmd = "delete route prefix=192.0.2.10/32"
	if err := s.Detach(ctx); err == nil {
		t.Fatal("expected Detach error when route delete fails")
	}
	if _, err := os.Stat(s.Config.StateFile); err != nil {
		t.Fatalf("state file removed despite failed route delete: %v", err)
	}
	if len(s.routes) == 0 {
		t.Fatal("s.routes cleared despite failed route delete")
	}
}

func TestAttachRejectsInvalidTUN(t *testing.T) {
	for name, tun := range map[string]netcfg.Interface{
		"zero_luid":  {Name: "mvtun0", Index: 23, LUID: 0, Up: true},
		"zero_index": {Name: "mvtun0", Index: 0, LUID: 0x83000000000003, Up: true},
	} {
		t.Run(name, func(t *testing.T) {
			w := &world{}
			s := newSession(t, w)
			s.Interfaces = func() ([]netcfg.Interface, error) {
				return []netcfg.Interface{
					{Name: "Wi-Fi", Index: 7, LUID: 0x47000000000001, Up: true, Gateway: netip.MustParseAddr("192.168.1.1"), Metric: 35},
					tun,
				}, nil
			}
			if err := s.Attach(context.Background()); err == nil {
				t.Fatalf("Attach accepted %s", name)
			}
			if _, err := os.Stat(s.Config.StateFile); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("state file written for invalid TUN: %v", err)
			}
			if w.installed != nil {
				t.Fatalf("firewall updated for invalid TUN: %+v", w.installed)
			}
		})
	}
}

func TestAttachResetsRoutesOnRetry(t *testing.T) {
	w := &world{failCmd: "add route prefix=128.0.0.0/1"}
	s := newSession(t, w)
	ctx := context.Background()
	if err := s.Attach(ctx); err == nil {
		t.Fatal("expected first Attach to fail")
	}
	w.failCmd = ""
	if err := s.Attach(ctx); err != nil {
		t.Fatalf("retry Attach: %v", err)
	}
	if len(s.routes) != 4 {
		t.Fatalf("len(s.routes) = %d, want 4 (no duplicates from prior partial attach)", len(s.routes))
	}
}

func TestAttachRetryFailureKeepsTrackedAndPersistedRoutes(t *testing.T) {
	w := &world{failCmd: "add route prefix=0.0.0.0/1"}
	s := newSession(t, w)
	ctx := context.Background()
	if err := s.Attach(ctx); err == nil {
		t.Fatal("expected first Attach to fail")
	}
	if len(s.routes) != 2 {
		t.Fatalf("after first partial Attach: len(s.routes) = %d, want 2", len(s.routes))
	}

	// Retry with a different endpoint and fail before adding any new route:
	// routes added by the first Attach must remain tracked and persisted so
	// Detach and Down still remove them.
	s.Config.Endpoints = []wfp.Endpoint{
		{Addr: netip.MustParseAddr("203.0.113.5"), Port: 443, Proto: "tcp"},
	}
	w.failCmd = "add route prefix=203.0.113.5/32"
	if err := s.Attach(ctx); err == nil {
		t.Fatal("expected retry Attach to fail")
	}
	if len(s.routes) != 2 {
		t.Fatalf("after failed retry Attach: len(s.routes) = %d, want 2 (%v)", len(s.routes), s.routes)
	}
	st, err := loadState(s.Config.StateFile)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"192.0.2.10/32", "198.51.100.20/32"} {
		found := false
		for _, r := range st.Routes {
			if r.Prefix.String() == want {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("persisted state lost previously-added route %s: %+v", want, st.Routes)
		}
	}

	w.failCmd = ""
	w.log = nil
	if err := s.Detach(ctx); err != nil {
		t.Fatalf("Detach: %v", err)
	}
	joined := strings.Join(w.log, "\n")
	for _, want := range []string{"delete route prefix=192.0.2.10/32", "delete route prefix=198.51.100.20/32"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("Detach did not remove %q:\n%s", want, joined)
		}
	}
}

func TestSaveStateAtomicPermsAndCleanup(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	path := filepath.Join(dir, "routes.json")
	if err := saveState(path, state{}); err != nil {
		t.Fatal(err)
	}
	assertPrivateDir(t, dir)
	assertPrivateFile(t, path)
	// Pre-existing directory ACL must not be modified; the file itself is protected.
	existingDir := t.TempDir()
	beforeACL := snapshotDirACL(t, existingDir)
	existingPath := filepath.Join(existingDir, "routes.json")
	if err := saveState(existingPath, state{}); err != nil {
		t.Fatal(err)
	}
	assertPrivateFile(t, existingPath)
	if afterACL := snapshotDirACL(t, existingDir); afterACL != beforeACL {
		t.Fatalf("pre-existing state dir ACL changed: before=%s after=%s", beforeACL, afterACL)
	}
	// Make target path a directory so Rename fails; temp files must be cleaned up.
	bad := filepath.Join(dir, "is-dir")
	if err := os.Mkdir(bad, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := saveState(bad, state{}); err == nil {
		t.Fatal("expected saveState failure when target is a directory")
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.Contains(e.Name(), ".tmp") {
			t.Fatalf("leftover temp file %s after failed saveState", e.Name())
		}
	}
}

func TestAttachSkipsLoopbackEndpoints(t *testing.T) {
	t.Run("loopback_only_without_gateway", func(t *testing.T) {
		w := &world{}
		s := newSession(t, w)
		s.Config.Endpoints = []wfp.Endpoint{
			{Addr: netip.MustParseAddr("127.0.0.1"), Port: 8443, Proto: "udp"},
			{Addr: netip.MustParseAddr("::ffff:127.0.0.1"), Port: 8443, Proto: "tcp"},
		}
		s.Interfaces = func() ([]netcfg.Interface, error) {
			return []netcfg.Interface{
				{Name: "mvtun0", Index: 23, LUID: 0x83000000000003, Up: true},
			}, nil
		}
		if err := s.Attach(context.Background()); err != nil {
			t.Fatalf("Attach with loopback-only endpoints failed: %v", err)
		}
		joined := strings.Join(w.log, "\n")
		if strings.Contains(joined, "127.0.0.1/32") {
			t.Fatalf("unexpected loopback host route in log:\n%s", joined)
		}
		if len(s.routes) != 2 {
			t.Fatalf("len(s.routes) = %d, want 2 (split default routes only): %+v", len(s.routes), s.routes)
		}
	})

	t.Run("mixed_loopback_and_remote", func(t *testing.T) {
		w := &world{}
		s := newSession(t, w)
		s.Config.Endpoints = []wfp.Endpoint{
			{Addr: netip.MustParseAddr("127.0.0.1"), Port: 8443, Proto: "udp"},
			{Addr: netip.MustParseAddr("192.0.2.10"), Port: 443, Proto: "tcp"},
		}
		if err := s.Attach(context.Background()); err != nil {
			t.Fatalf("Attach failed: %v", err)
		}
		joined := strings.Join(w.log, "\n")
		if strings.Contains(joined, "127.0.0.1/32") {
			t.Fatalf("unexpected loopback host route in log:\n%s", joined)
		}
		if !strings.Contains(joined, "add route prefix=192.0.2.10/32") {
			t.Fatalf("missing remote host route in log:\n%s", joined)
		}
		if len(s.routes) != 3 {
			t.Fatalf("len(s.routes) = %d, want 3: %+v", len(s.routes), s.routes)
		}
	})
}

func TestRecoverGatewaySwitchReplacesRoutesAndDNS(t *testing.T) {
	w := &world{}
	s := newSession(t, w)
	ctx := context.Background()
	if err := s.Lock(ctx); err != nil {
		t.Fatal(err)
	}
	if err := s.Attach(ctx); err != nil {
		t.Fatal(err)
	}

	gw1, err := s.CurrentGateway()
	if err != nil {
		t.Fatal(err)
	}
	if !gw1.Present || gw1.IfIndex != 7 || gw1.NextHop != netip.MustParseAddr("192.168.1.1") {
		t.Fatalf("unexpected initial gateway: %+v", gw1)
	}

	// Switch Wi-Fi adapter and gateway.
	s.Interfaces = func() ([]netcfg.Interface, error) {
		return []netcfg.Interface{
			{Name: "Wi-Fi-2", Index: 12, LUID: 0x91000000000004, Up: true, Gateway: netip.MustParseAddr("10.20.0.1"), Metric: 25},
			{Name: "mvtun0", Index: 23, LUID: 0x83000000000003, Up: true},
		}, nil
	}
	gw2, err := s.CurrentGateway()
	if err != nil {
		t.Fatal(err)
	}
	if !gw2.Present || gw2.IfIndex != 12 || gw2.NextHop != netip.MustParseAddr("10.20.0.1") || gw2 == gw1 {
		t.Fatalf("unexpected switched gateway: %+v", gw2)
	}

	w.log = nil
	if err := s.Recover(ctx); err != nil {
		t.Fatalf("Recover: %v", err)
	}

	// Kill switch must never be removed or unnecessarily replaced.
	for _, line := range w.log {
		if strings.HasPrefix(line, "wfp ") {
			t.Fatalf("Recover touched WFP when TUN LUID was unchanged: %s", line)
		}
	}
	joined := strings.Join(w.log, "\n")
	addNew1 := strings.Index(joined, "add route prefix=192.0.2.10/32 interface=12 nexthop=10.20.0.1")
	addNew2 := strings.Index(joined, "add route prefix=198.51.100.20/32 interface=12 nexthop=10.20.0.1")
	delOld1 := strings.Index(joined, "delete route prefix=192.0.2.10/32 interface=7 nexthop=192.168.1.1")
	delOld2 := strings.Index(joined, "delete route prefix=198.51.100.20/32 interface=7 nexthop=192.168.1.1")
	if addNew1 < 0 || addNew2 < 0 || delOld1 < 0 || delOld2 < 0 {
		t.Fatalf("missing expected add/delete in Recover log:\n%s", joined)
	}
	// New bypass routes must be added BEFORE old ones are deleted (no loop window).
	if addNew1 > delOld1 || addNew2 > delOld2 || addNew1 > delOld2 || addNew2 > delOld1 {
		t.Fatalf("old bypass routes deleted before new ones were added:\n%s", joined)
	}
	for _, want := range []string{
		"add route prefix=0.0.0.0/1 interface=23 nexthop=0.0.0.0",
		"add route prefix=128.0.0.0/1 interface=23 nexthop=0.0.0.0",
		"set interface interface=23 metric=1 store=active",
		"set dnsservers name=23 source=static address=198.18.0.3 register=none validate=no",
		"ipconfig /flushdns",
	} {
		if !strings.Contains(joined, want) {
			t.Fatalf("missing %q in Recover log:\n%s", want, joined)
		}
	}

	// Final persisted state must contain only the new active routes (4 total).
	st, err := loadState(s.Config.StateFile)
	if err != nil {
		t.Fatal(err)
	}
	if len(st.Routes) != 4 || len(s.routes) != 4 {
		t.Fatalf("routes mismatch: state=%+v mem=%+v", st.Routes, s.routes)
	}
	for _, r := range st.Routes {
		if r.NextHop == netip.MustParseAddr("192.168.1.1") {
			t.Fatalf("stale route remained in state: %+v", st.Routes)
		}
	}
}

func TestRecoverSameAdapterGatewayChange(t *testing.T) {
	w := &world{}
	s := newSession(t, w)
	ctx := context.Background()
	if err := s.Lock(ctx); err != nil {
		t.Fatal(err)
	}
	if err := s.Attach(ctx); err != nil {
		t.Fatal(err)
	}

	// Same interface index 7, gateway changed by DHCP lease renewal.
	s.Interfaces = func() ([]netcfg.Interface, error) {
		return []netcfg.Interface{
			{Name: "Wi-Fi", Index: 7, LUID: 0x47000000000001, Up: true, Gateway: netip.MustParseAddr("192.168.2.1"), Metric: 35},
			{Name: "mvtun0", Index: 23, LUID: 0x83000000000003, Up: true},
		}, nil
	}
	w.log = nil
	if err := s.Recover(ctx); err != nil {
		t.Fatalf("Recover: %v", err)
	}
	joined := strings.Join(w.log, "\n")
	if !strings.Contains(joined, "add route prefix=192.0.2.10/32 interface=7 nexthop=192.168.2.1") {
		t.Fatalf("missing new DHCP gateway route:\n%s", joined)
	}
	if !strings.Contains(joined, "delete route prefix=192.0.2.10/32 interface=7 nexthop=192.168.1.1") {
		t.Fatalf("missing old DHCP gateway route delete:\n%s", joined)
	}
	if !strings.Contains(joined, "set dnsservers name=23 source=static address=198.18.0.3") {
		t.Fatalf("DNS not re-applied:\n%s", joined)
	}
}

func TestRecoverSameGatewayForcesReinstall(t *testing.T) {
	w := &world{}
	s := newSession(t, w)
	ctx := context.Background()
	if err := s.Lock(ctx); err != nil {
		t.Fatal(err)
	}
	if err := s.Attach(ctx); err != nil {
		t.Fatal(err)
	}
	// Sleep/resume with identical gateway: must still re-install routes + DNS.
	w.log = nil
	if err := s.Recover(ctx); err != nil {
		t.Fatalf("Recover: %v", err)
	}
	joined := strings.Join(w.log, "\n")
	for _, want := range []string{
		"add route prefix=192.0.2.10/32 interface=7 nexthop=192.168.1.1",
		"add route prefix=198.51.100.20/32 interface=7 nexthop=192.168.1.1",
		"add route prefix=0.0.0.0/1 interface=23 nexthop=0.0.0.0",
		"add route prefix=128.0.0.0/1 interface=23 nexthop=0.0.0.0",
		"set interface interface=23 metric=1 store=active",
		"set dnsservers name=23 source=static address=198.18.0.3 register=none validate=no",
		"ipconfig /flushdns",
	} {
		if !strings.Contains(joined, want) {
			t.Fatalf("missing %q:\n%s", want, joined)
		}
	}
	if strings.Contains(joined, "wfp ") {
		t.Fatalf("unexpected WFP call:\n%s", joined)
	}
}

func TestRecoverTUNLUIDChangedReappliesWFPAtomically(t *testing.T) {
	w := &world{}
	s := newSession(t, w)
	ctx := context.Background()
	if err := s.Lock(ctx); err != nil {
		t.Fatal(err)
	}
	if err := s.Attach(ctx); err != nil {
		t.Fatal(err)
	}
	s.Interfaces = func() ([]netcfg.Interface, error) {
		return []netcfg.Interface{
			{Name: "Wi-Fi", Index: 7, LUID: 0x47000000000001, Up: true, Gateway: netip.MustParseAddr("192.168.1.1"), Metric: 35},
			{Name: "mvtun0", Index: 29, LUID: 0x89000000000009, Up: true},
		}, nil
	}
	w.log = nil
	if err := s.Recover(ctx); err != nil {
		t.Fatalf("Recover: %v", err)
	}
	if w.installed == nil || w.installed.TUNLUID != 0x89000000000009 {
		t.Fatalf("WFP TUN LUID not updated: %+v", w.installed)
	}
	joined := strings.Join(w.log, "\n")
	if strings.Contains(joined, "wfp remove") {
		t.Fatalf("Recover must never call wfp remove:\n%s", joined)
	}
	if !strings.Contains(joined, "wfp apply tun_luid=0x89000000000009") {
		t.Fatalf("missing atomic wfp apply with new LUID:\n%s", joined)
	}
	if !strings.Contains(joined, "set dnsservers name=29 source=static address=198.18.0.3") {
		t.Fatalf("DNS not applied to new TUN index 29:\n%s", joined)
	}
}

func TestRecoverNoGatewayFailsClosed(t *testing.T) {
	w := &world{}
	s := newSession(t, w)
	ctx := context.Background()
	if err := s.Lock(ctx); err != nil {
		t.Fatal(err)
	}
	if err := s.Attach(ctx); err != nil {
		t.Fatal(err)
	}
	s.Interfaces = func() ([]netcfg.Interface, error) {
		return []netcfg.Interface{
			{Name: "Wi-Fi", Index: 7, LUID: 0x47000000000001, Up: false},
			{Name: "mvtun0", Index: 23, LUID: 0x83000000000003, Up: true},
		}, nil
	}
	w.log = nil
	if err := s.Recover(ctx); err == nil {
		t.Fatal("expected Recover error when no gateway is available")
	}
	if len(w.log) != 0 {
		t.Fatalf("Recover ran commands without a gateway: %v", w.log)
	}
	if w.installed == nil {
		t.Fatal("kill switch removed when no gateway was available")
	}
	if len(s.routes) != 4 {
		t.Fatalf("existing routes dropped when no gateway was available: %+v", s.routes)
	}
}

func TestRecoverAddRouteFailureKeepsStaleRoutesAndUnionState(t *testing.T) {
	w := &world{}
	s := newSession(t, w)
	ctx := context.Background()
	if err := s.Lock(ctx); err != nil {
		t.Fatal(err)
	}
	if err := s.Attach(ctx); err != nil {
		t.Fatal(err)
	}
	s.Interfaces = func() ([]netcfg.Interface, error) {
		return []netcfg.Interface{
			{Name: "Wi-Fi-2", Index: 12, LUID: 0x91000000000004, Up: true, Gateway: netip.MustParseAddr("10.20.0.1"), Metric: 25},
			{Name: "mvtun0", Index: 23, LUID: 0x83000000000003, Up: true},
		}, nil
	}
	w.failCmd = "add route prefix=198.51.100.20/32 interface=12"
	w.log = nil
	if err := s.Recover(ctx); err == nil {
		t.Fatal("expected Recover error on AddRoute failure")
	}
	if w.installed == nil {
		t.Fatal("kill switch removed on AddRoute failure")
	}
	joined := strings.Join(w.log, "\n")
	if strings.Contains(joined, "delete route prefix=192.0.2.10/32 interface=7") ||
		strings.Contains(joined, "delete route prefix=198.51.100.20/32 interface=7") {
		t.Fatalf("stale routes deleted despite failed add:\n%s", joined)
	}
	st, err := loadState(s.Config.StateFile)
	if err != nil {
		t.Fatal(err)
	}
	if len(st.Routes) != 6 {
		t.Fatalf("persisted state must hold union (6 routes) on crash/failure, got %d: %+v", len(st.Routes), st.Routes)
	}
}

func TestRecoverDeleteStaleFailureRetainsInStateAndAppliesDNS(t *testing.T) {
	w := &world{}
	s := newSession(t, w)
	ctx := context.Background()
	if err := s.Lock(ctx); err != nil {
		t.Fatal(err)
	}
	if err := s.Attach(ctx); err != nil {
		t.Fatal(err)
	}
	s.Interfaces = func() ([]netcfg.Interface, error) {
		return []netcfg.Interface{
			{Name: "Wi-Fi-2", Index: 12, LUID: 0x91000000000004, Up: true, Gateway: netip.MustParseAddr("10.20.0.1"), Metric: 25},
			{Name: "mvtun0", Index: 23, LUID: 0x83000000000003, Up: true},
		}, nil
	}
	w.failCmd = "delete route prefix=192.0.2.10/32 interface=7"
	w.log = nil
	if err := s.Recover(ctx); err == nil {
		t.Fatal("expected Recover error when stale route delete fails")
	}
	joined := strings.Join(w.log, "\n")
	if !strings.Contains(joined, "set dnsservers name=23 source=static address=198.18.0.3") {
		t.Fatalf("DNS was not re-applied after stale route delete failure:\n%s", joined)
	}
	st, err := loadState(s.Config.StateFile)
	if err != nil {
		t.Fatal(err)
	}
	if len(st.Routes) != 5 {
		t.Fatalf("expected 4 new + 1 undeleted stale route (5), got %d: %+v", len(st.Routes), st.Routes)
	}
}

func TestRecoverMetricFailureStillAppliesDNS(t *testing.T) {
	w := &world{}
	s := newSession(t, w)
	ctx := context.Background()
	if err := s.Lock(ctx); err != nil {
		t.Fatal(err)
	}
	if err := s.Attach(ctx); err != nil {
		t.Fatal(err)
	}
	w.failCmd = "set interface interface=23 metric=1"
	w.log = nil
	if err := s.Recover(ctx); err == nil {
		t.Fatal("expected Recover error on metric failure")
	}
	joined := strings.Join(w.log, "\n")
	if !strings.Contains(joined, "set dnsservers name=23 source=static address=198.18.0.3") ||
		!strings.Contains(joined, "ipconfig /flushdns") {
		t.Fatalf("DNS/flush skipped after metric failure:\n%s", joined)
	}
}

func TestAttachInvalidWFPPlanDoesNotWriteState(t *testing.T) {
	w := &world{}
	s := newSession(t, w)
	s.Config.App = "" // invalid for wfp.Plan
	if err := s.Attach(context.Background()); err == nil {
		t.Fatal("expected Attach error for empty App")
	}
	if _, err := os.Stat(s.Config.StateFile); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("state file written despite invalid WFP plan: %v", err)
	}
}

func TestAutoLANRefreshAndRecover(t *testing.T) {
	p := netip.MustParsePrefix
	ctx := context.Background()
	w := &world{}
	s := newSession(t, w)
	s.Config.LAN = nil
	s.Config.AutoLAN = true
	s.Config.ExtraLAN = []netip.Prefix{p("10.99.0.0/16")}

	var ifs []netcfg.Interface
	var ifErr error
	s.Interfaces = func() ([]netcfg.Interface, error) { return ifs, ifErr }

	// Boot before DHCP: no adapter prefixes yet, only ExtraLAN is permitted.
	ifs = []netcfg.Interface{
		{Name: "mvtun0", Index: 23, LUID: 0x83000000000003, Up: true},
	}
	if err := s.Lock(ctx); err != nil {
		t.Fatalf("Lock: %v", err)
	}
	if !slices.Equal(w.installed.LAN, []netip.Prefix{p("10.99.0.0/16")}) {
		t.Fatalf("Lock LAN = %v, want [10.99.0.0/16]", w.installed.LAN)
	}

	// DHCP assigns 192.168.10.5/24 (plus a public prefix that must be ignored).
	ifs = []netcfg.Interface{
		{
			Name:     "Wi-Fi",
			Index:    7,
			LUID:     0x47000000000001,
			Up:       true,
			Gateway:  netip.MustParseAddr("192.168.10.1"),
			Metric:   35,
			Prefixes: []netip.Prefix{p("192.168.10.5/24"), p("203.0.113.5/24")},
		},
		{Name: "mvtun0", Index: 23, LUID: 0x83000000000003, Up: true},
	}
	if err := s.Attach(ctx); err != nil {
		t.Fatalf("Attach: %v", err)
	}
	w.log = nil
	if err := s.RefreshLAN(ctx); err != nil {
		t.Fatalf("RefreshLAN: %v", err)
	}
	wantLAN := []netip.Prefix{p("192.168.10.0/24"), p("10.99.0.0/16")}
	if !slices.Equal(w.installed.LAN, wantLAN) || w.installed.TUNLUID != 0x83000000000003 {
		t.Fatalf("after RefreshLAN: lan=%v luid=%#x", w.installed.LAN, w.installed.TUNLUID)
	}
	if len(w.log) != 1 || !strings.HasPrefix(w.log[0], "wfp apply ") {
		t.Fatalf("expected single wfp apply, got %v", w.log)
	}

	// Unchanged RefreshLAN is a no-op.
	w.log = nil
	if err := s.RefreshLAN(ctx); err != nil {
		t.Fatalf("RefreshLAN unchanged: %v", err)
	}
	if len(w.log) != 0 {
		t.Fatalf("unexpected WFP call on unchanged LAN: %v", w.log)
	}

	// AllowEndpoints preserves the refreshed AutoLAN set.
	if err := s.AllowEndpoints(ctx, []wfp.Endpoint{epNew}); err != nil {
		t.Fatalf("AllowEndpoints: %v", err)
	}
	if !slices.Equal(w.installed.LAN, wantLAN) {
		t.Fatalf("AllowEndpoints lost refreshed LAN: %v", w.installed.LAN)
	}

	// Wi-Fi switch in Recover updates both routes and WFP LAN atomically.
	ifs = []netcfg.Interface{
		{
			Name:     "Wi-Fi-2",
			Index:    12,
			LUID:     0x91000000000004,
			Up:       true,
			Gateway:  netip.MustParseAddr("10.20.0.1"),
			Metric:   25,
			Prefixes: []netip.Prefix{p("10.20.0.42/24")},
		},
		{Name: "mvtun0", Index: 23, LUID: 0x83000000000003, Up: true},
	}
	w.log = nil
	if err := s.Recover(ctx); err != nil {
		t.Fatalf("Recover: %v", err)
	}
	wantSwitched := []netip.Prefix{p("10.20.0.0/24"), p("10.99.0.0/16")}
	if !slices.Equal(w.installed.LAN, wantSwitched) {
		t.Fatalf("Recover LAN = %v, want %v", w.installed.LAN, wantSwitched)
	}

	// Interface error during RefreshLAN must not wipe existing LAN.
	ifErr = errors.New("adapters unavailable")
	w.log = nil
	if err := s.RefreshLAN(ctx); !errors.Is(err, ifErr) {
		t.Fatalf("RefreshLAN error = %v, want %v", err, ifErr)
	}
	if len(w.log) != 0 || !slices.Equal(w.installed.LAN, wantSwitched) {
		t.Fatalf("RefreshLAN error modified WFP: log=%v lan=%v", w.log, w.installed.LAN)
	}
	ifErr = nil

	// After Detach/Unlock, RefreshLAN and UpdateLAN are no-ops.
	if err := s.Detach(ctx); err != nil {
		t.Fatalf("Detach: %v", err)
	}
	if err := s.Unlock(ctx); err != nil {
		t.Fatalf("Unlock: %v", err)
	}
	w.log = nil
	if err := s.RefreshLAN(ctx); err != nil {
		t.Fatalf("RefreshLAN after Unlock: %v", err)
	}
	if err := s.UpdateLAN(ctx, []netip.Prefix{p("192.168.1.0/24")}); err != nil {
		t.Fatalf("UpdateLAN after Unlock: %v", err)
	}
	if len(w.log) != 0 || w.installed != nil {
		t.Fatalf("LAN update ran after Unlock: log=%v installed=%+v", w.log, w.installed)
	}
}

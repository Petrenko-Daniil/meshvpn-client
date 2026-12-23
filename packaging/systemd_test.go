package packaging_test

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// safeScriptEnv prepends failing stubs for privileged/network host binaries
// so packaging script tests can never touch systemd, routes, firewall, or sudo.
func safeScriptEnv(t *testing.T) []string {
	t.Helper()
	stubDir := t.TempDir()
	for _, name := range []string{"systemctl", "ip", "nft", "resolvectl", "sudo", "getent", "groupadd", "usermod"} {
		stub := filepath.Join(stubDir, name)
		body := "#!/bin/sh\necho \"unexpected host command: " + name + " $*\" >&2\nexit 99\n"
		if err := os.WriteFile(stub, []byte(body), 0o755); err != nil { //nolint:gosec // temp test stub
			t.Fatal(err)
		}
	}
	env := os.Environ()
	out := make([]string, 0, len(env)+1)
	foundPath := false
	for _, kv := range env {
		if after, ok := strings.CutPrefix(kv, "PATH="); ok {
			out = append(out, "PATH="+stubDir+string(os.PathListSeparator)+after)
			foundPath = true
		} else {
			out = append(out, kv)
		}
	}
	if !foundPath {
		out = append(out, "PATH="+stubDir)
	}
	return out
}

func runBashScript(t *testing.T, script string, env []string, args ...string) (string, string, error) {
	t.Helper()
	cmdArgs := append([]string{script}, args...)
	cmd := exec.Command("bash", cmdArgs...) //nolint:gosec // runs repo packaging script in test
	cmd.Env = env
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	return stdout.String(), stderr.String(), err
}

func assertDirEmpty(t *testing.T, dir string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		names := make([]string, len(entries))
		for i, e := range entries {
			names[i] = e.Name()
		}
		t.Fatalf("dry-run modified DESTDIR %s: %v", dir, names)
	}
}

func TestSystemdInstallDryRun(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("systemd packaging scripts require Unix/bash")
	}
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("bash not installed")
	}

	env := safeScriptEnv(t)
	script := filepath.Join("systemd", "install.sh")
	srcDir := t.TempDir()
	fakeBin := filepath.Join(srcDir, "meshvpn")
	fakePaths := filepath.Join(srcDir, "paths.json")
	fakeBundle := filepath.Join(srcDir, "bundle.cbor")
	for _, f := range []string{fakeBin, fakePaths, fakeBundle} {
		if err := os.WriteFile(f, []byte("stub\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	// Default dry-run into empty temp DESTDIR must succeed without creating files.
	destdir := t.TempDir()
	stdout, stderr, err := runBashScript(t, script, env,
		"--dry-run", "--destdir", destdir, "--binary", fakeBin)
	if err != nil {
		t.Fatalf("install.sh --dry-run failed: %v\nstdout:\n%s\nstderr:\n%s", err, stdout, stderr)
	}
	for _, want := range []string{
		"[dry-run] install -m 0755",
		filepath.Join(destdir, "usr/bin/meshvpn"),
		filepath.Join(destdir, "etc/systemd/system/meshvpn.service"),
		filepath.Join(destdir, "etc/systemd/system/meshvpn-boot.service"),
		filepath.Join(destdir, "etc/systemd/system/meshvpn.service.d/10-meshvpn.conf"),
		"multi-user.target.wants/meshvpn.service",
		"sysinit.target.wants/meshvpn-boot.service",
		"staged MeshVPN client under " + destdir,
	} {
		if !strings.Contains(stdout, want) {
			t.Fatalf("install.sh --dry-run output missing %q:\n%s", want, stdout)
		}
	}
	assertDirEmpty(t, destdir)

	// Verify unit files have firewall ordering (H1), fail-safe boot guards (H2),
	// and shutdown-safe ExecStopPost.
	bootUnit, err := os.ReadFile(filepath.Join("systemd", "meshvpn-boot.service"))
	if err != nil {
		t.Fatalf("read meshvpn-boot.service: %v", err)
	}
	bootText := string(bootUnit)
	afterLine := findUnitDirective(bootText, "After")
	for _, want := range []string{
		"local-fs.target",
		"nftables.service",
		"firewalld.service",
		"iptables.service",
		"ip6tables.service",
	} {
		if !containsWord(afterLine, want) {
			t.Fatalf("meshvpn-boot.service After=%q missing %q", afterLine, want)
		}
	}
	beforeLine := findUnitDirective(bootText, "Before")
	if !containsWord(beforeLine, "network-pre.target") {
		t.Fatalf("meshvpn-boot.service Before=%q missing network-pre.target", beforeLine)
	}
	for _, want := range []string{
		"DefaultDependencies=no",
		"Before=network-pre.target shutdown.target",
		"ConditionPathExists=/var/lib/meshvpn/killswitch.nft",
		"ConditionPathExists=/usr/bin/meshvpn",
		"ConditionFileIsExecutable=/usr/bin/meshvpn",
		"ConditionPathExists=!/etc/meshvpn/no-boot-lock",
		"ConditionPathExists=|/etc/systemd/system/multi-user.target.wants/meshvpn.service",
		"ConditionPathExists=|/run/systemd/system/multi-user.target.wants/meshvpn.service",
		"ConditionPathExists=|/usr/lib/systemd/system/multi-user.target.wants/meshvpn.service",
		"WantedBy=sysinit.target",
	} {
		if !strings.Contains(bootText, want) {
			t.Fatalf("meshvpn-boot.service missing %q:\n%s", want, bootText)
		}
	}
	for _, forbid := range []string{
		"ExecStop=",
		"Requisite=meshvpn.service",
		"PartOf=meshvpn.service",
	} {
		if strings.Contains(bootText, forbid) {
			t.Fatalf("meshvpn-boot.service must not contain %q:\n%s", forbid, bootText)
		}
	}
	mainUnit, err := os.ReadFile(filepath.Join("systemd", "meshvpn.service"))
	if err != nil {
		t.Fatalf("read meshvpn.service: %v", err)
	}
	mainText := string(mainUnit)
	if got := findUnitSectionDirective(mainText, "Unit", "StartLimitIntervalSec"); got != "0" {
		t.Fatalf("meshvpn.service [Unit] StartLimitIntervalSec = %q, want 0:\n%s", got, mainText)
	}
	if got := findUnitSectionDirective(mainText, "Service", "StartLimitIntervalSec"); got != "" {
		t.Fatalf("meshvpn.service StartLimitIntervalSec must be in [Unit], not [Service] (got %q):\n%s", got, mainText)
	}
	// The default configuration source: `connect` is refused for --paths.
	if got := findUnitSectionDirective(mainText, "Service", "ExecStart"); got != "/usr/bin/meshvpn up" {
		t.Fatalf("meshvpn.service ExecStart = %q, want `up` without --paths", got)
	}
	if !strings.Contains(mainText, "is-system-running") || !strings.Contains(mainText, "stopping") {
		t.Fatalf("meshvpn.service ExecStopPost must skip down during system shutdown:\n%s", mainText)
	}
	if !strings.Contains(mainText, "Also=meshvpn-boot.service") {
		t.Fatalf("meshvpn.service [Install] must declare Also=meshvpn-boot.service:\n%s", mainText)
	}

	// Stage into a temp DESTDIR (no --dry-run) with custom paths and unit name
	// to verify all generated unit paths and enablement/disablement symlinks.
	staged := t.TempDir()
	stdout, stderr, err = runBashScript(t, script, env,
		"--destdir", staged,
		"--binary", fakeBin,
		"--bin-dest", "/usr/local/bin/meshvpn",
		"--config-dir", "/etc/meshvpn-custom",
		"--state-dir", "/var/lib/meshvpn-custom",
		"--unit-dest", "/etc/systemd/system/meshvpn-custom.service")
	if err != nil {
		t.Fatalf("install.sh staged install failed: %v\nstdout:\n%s\nstderr:\n%s", err, stdout, stderr)
	}
	stagedBoot, err := os.ReadFile(filepath.Join(staged, "etc/systemd/system/meshvpn-boot.service")) //nolint:gosec // temp test path
	if err != nil {
		t.Fatalf("read staged meshvpn-boot.service: %v", err)
	}
	stagedBootText := string(stagedBoot)
	for _, want := range []string{
		"ConditionPathExists=/var/lib/meshvpn-custom/killswitch.nft",
		"ConditionPathExists=/usr/local/bin/meshvpn",
		"ConditionFileIsExecutable=/usr/local/bin/meshvpn",
		"ConditionPathExists=!/etc/meshvpn-custom/no-boot-lock",
		"ConditionPathExists=|/etc/systemd/system/multi-user.target.wants/meshvpn-custom.service",
		"ConditionPathExists=|/run/systemd/system/multi-user.target.wants/meshvpn-custom.service",
		"ConditionPathExists=|/usr/lib/systemd/system/multi-user.target.wants/meshvpn-custom.service",
	} {
		if !strings.Contains(stagedBootText, want) {
			t.Fatalf("staged boot unit missing %q:\n%s", want, stagedBootText)
		}
	}
	stagedDropin, err := os.ReadFile(filepath.Join(staged, "etc/systemd/system/meshvpn-custom.service.d/10-meshvpn.conf")) //nolint:gosec // temp test path
	if err != nil {
		t.Fatalf("read staged drop-in: %v", err)
	}
	if !strings.Contains(string(stagedDropin), "is-system-running") || !strings.Contains(string(stagedDropin), "--state-dir /var/lib/meshvpn-custom") {
		t.Fatalf("staged drop-in missing shutdown guard or state-dir:\n%s", stagedDropin)
	}
	mainWants := filepath.Join(staged, "etc/systemd/system/multi-user.target.wants/meshvpn-custom.service")
	bootWants := filepath.Join(staged, "etc/systemd/system/sysinit.target.wants/meshvpn-boot.service")
	for _, link := range []string{mainWants, bootWants} {
		if _, err := os.Lstat(link); err != nil {
			t.Fatalf("expected enablement symlink %s: %v", link, err)
		}
	}

	// Re-running staged install with --no-enable must remove both enablement symlinks.
	stdout, stderr, err = runBashScript(t, script, env,
		"--destdir", staged,
		"--binary", fakeBin,
		"--bin-dest", "/usr/local/bin/meshvpn",
		"--config-dir", "/etc/meshvpn-custom",
		"--state-dir", "/var/lib/meshvpn-custom",
		"--unit-dest", "/etc/systemd/system/meshvpn-custom.service",
		"--no-enable")
	if err != nil {
		t.Fatalf("install.sh staged --no-enable failed: %v\nstdout:\n%s\nstderr:\n%s", err, stdout, stderr)
	}
	for _, link := range []string{mainWants, bootWants} {
		if _, err := os.Lstat(link); !os.IsNotExist(err) {
			t.Fatalf("expected --no-enable to remove %s, err=%v", link, err)
		}
	}

	// Installing --unit-dest outside /etc/systemd/system (e.g. /usr/lib/systemd/system)
	// must keep all three wants directories in ConditionPathExists=| lines so
	// `systemctl enable` (which writes under /etc/systemd/system) still satisfies them.
	vendorStaged := t.TempDir()
	stdout, stderr, err = runBashScript(t, script, env,
		"--destdir", vendorStaged,
		"--binary", fakeBin,
		"--unit-dest", "/usr/lib/systemd/system/meshvpn-vendor.service")
	if err != nil {
		t.Fatalf("install.sh vendor --unit-dest failed: %v\nstdout:\n%s\nstderr:\n%s", err, stdout, stderr)
	}
	vendorBoot, err := os.ReadFile(filepath.Join(vendorStaged, "usr/lib/systemd/system/meshvpn-boot.service")) //nolint:gosec // temp test path
	if err != nil {
		t.Fatalf("read vendor meshvpn-boot.service: %v", err)
	}
	vendorBootText := string(vendorBoot)
	for _, want := range []string{
		"ConditionPathExists=|/etc/systemd/system/multi-user.target.wants/meshvpn-vendor.service",
		"ConditionPathExists=|/run/systemd/system/multi-user.target.wants/meshvpn-vendor.service",
		"ConditionPathExists=|/usr/lib/systemd/system/multi-user.target.wants/meshvpn-vendor.service",
	} {
		if count := strings.Count(vendorBootText, want); count != 1 {
			t.Fatalf("vendor boot unit count(%q) = %d, want 1:\n%s", want, count, vendorBootText)
		}
	}

	// Custom flags with --paths, --no-enable, --no-start, custom --state-dir and --explain-log.
	destdir2 := t.TempDir()
	stdout, stderr, err = runBashScript(t, script, env,
		"--dry-run", "--destdir", destdir2,
		"--binary", fakeBin,
		"--paths", fakePaths,
		"--state-dir", "/var/lib/meshvpn-custom",
		"--explain-log", "/var/log/meshvpn/explain.log",
		"--tun", "mvtun1",
		"--mark", "0x4d60",
		"--no-geo-split",
		"--no-enable",
		"--no-start",
		"--log-level", "info",
	)
	if err != nil {
		t.Fatalf("install.sh custom --dry-run failed: %v\nstdout:\n%s\nstderr:\n%s", err, stdout, stderr)
	}
	if !strings.Contains(stdout, "paths.json") {
		t.Fatalf("expected paths.json install line:\n%s", stdout)
	}
	if strings.Contains(stdout, "ln -sfn") {
		t.Fatalf("--no-enable should not emit ln -sfn:\n%s", stdout)
	}
	assertDirEmpty(t, destdir2)

	// Invalid arguments must fail cleanly without modifying DESTDIR.
	badCases := []struct {
		name string
		args []string
		want string
	}{
		{"paths and bundle", []string{"--paths", fakePaths, "--bundle", fakeBundle}, "mutually exclusive"},
		{"no-start and start", []string{"--no-start", "--start"}, "mutually exclusive"},
		{"zero mark", []string{"--mark", "0"}, "non-zero"},
		{"geo-mark collides with mark", []string{"--geo-mark", "19798"}, "differ from --mark"},
		{"relative bin-dest", []string{"--bin-dest", "usr/bin/meshvpn"}, "absolute path"},
		{"explain-log in /etc", []string{"--explain-log", "/etc/explain.log"}, "system directory"},
		{"tun name too long", []string{"--tun", "thisnameiswaytoolong"}, "--tun"},
	}
	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			d := t.TempDir()
			args := append([]string{"--dry-run", "--destdir", d, "--binary", fakeBin}, tc.args...)
			out, errOut, err := runBashScript(t, script, env, args...)
			if err == nil {
				t.Fatalf("expected failure for %s, got stdout:\n%s", tc.name, out)
			}
			if !strings.Contains(errOut, tc.want) {
				t.Fatalf("stderr = %q, want substring %q", errOut, tc.want)
			}
			assertDirEmpty(t, d)
		})
	}
}

func TestSystemdUninstallPurgeGuards(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("systemd packaging scripts require Unix/bash")
	}
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("bash not installed")
	}

	env := safeScriptEnv(t)
	script := filepath.Join("systemd", "uninstall.sh")

	makeSentinelDir := func(t *testing.T, base, rel string) (string, string) {
		t.Helper()
		dir := filepath.Join(base, rel)
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		sentinel := filepath.Join(dir, "keep.txt")
		if err := os.WriteFile(sentinel, []byte("keep\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		return dir, sentinel
	}

	// Guard rejections: bad basenames, dot segments, relative paths, root.
	base := t.TempDir()
	_, badCfgSentinel := makeSentinelDir(t, base, "etc/not-meshvpn")
	_, badStateSentinel := makeSentinelDir(t, base, "var/lib/other")
	_, goodCfgSentinel := makeSentinelDir(t, base, "etc/meshvpn")
	_, goodStateSentinel := makeSentinelDir(t, base, "var/lib/meshvpn")

	guardCases := []struct {
		name string
		args []string
		want string
	}{
		{"config basename", []string{"--config-dir", "/etc/not-meshvpn"}, "basename must be 'meshvpn'"},
		{"state basename", []string{"--state-dir", "/var/lib/other"}, "basename must be 'meshvpn'"},
		{"config dotdot", []string{"--config-dir", "/etc/meshvpn/../meshvpn"}, ". or .."},
		{"state dot", []string{"--state-dir", "/var/lib/./meshvpn"}, ". or .."},
		{"config relative", []string{"--config-dir", "etc/meshvpn"}, "absolute path"},
		{"state root", []string{"--state-dir", "/"}, "must not be /"},
	}
	for _, tc := range guardCases {
		t.Run(tc.name, func(t *testing.T) {
			args := append([]string{"--dry-run", "--destdir", base, "--purge"}, tc.args...)
			out, errOut, err := runBashScript(t, script, env, args...)
			if err == nil {
				t.Fatalf("expected --purge guard failure for %s, got stdout:\n%s", tc.name, out)
			}
			if !strings.Contains(errOut, tc.want) {
				t.Fatalf("stderr = %q, want substring %q", errOut, tc.want)
			}
		})
	}
	for _, s := range []string{badCfgSentinel, badStateSentinel, goodCfgSentinel, goodStateSentinel} {
		if _, err := os.Stat(s); err != nil {
			t.Fatalf("sentinel missing after rejected purge: %s: %v", s, err)
		}
	}

	// Symlink guards for --config-dir and --state-dir targets.
	t.Run("symlink config-dir", func(t *testing.T) {
		dest := t.TempDir()
		_, realSentinel := makeSentinelDir(t, dest, "real-cfg/meshvpn")
		if err := os.MkdirAll(filepath.Join(dest, "etc"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(filepath.Join(dest, "real-cfg/meshvpn"), filepath.Join(dest, "etc/meshvpn")); err != nil {
			t.Fatal(err)
		}
		_, errOut, err := runBashScript(t, script, env, "--dry-run", "--destdir", dest, "--purge")
		if err == nil || !strings.Contains(errOut, "symlink") {
			t.Fatalf("expected symlink refusal, err=%v stderr=%q", err, errOut)
		}
		if _, err := os.Stat(realSentinel); err != nil {
			t.Fatalf("symlink target sentinel missing: %v", err)
		}
	})

	t.Run("symlink state-dir", func(t *testing.T) {
		dest := t.TempDir()
		_, realSentinel := makeSentinelDir(t, dest, "real-state/meshvpn")
		if err := os.MkdirAll(filepath.Join(dest, "var/lib"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(filepath.Join(dest, "real-state/meshvpn"), filepath.Join(dest, "var/lib/meshvpn")); err != nil {
			t.Fatal(err)
		}
		_, errOut, err := runBashScript(t, script, env, "--dry-run", "--destdir", dest, "--purge")
		if err == nil || !strings.Contains(errOut, "symlink") {
			t.Fatalf("expected symlink refusal, err=%v stderr=%q", err, errOut)
		}
		if _, err := os.Stat(realSentinel); err != nil {
			t.Fatalf("symlink target sentinel missing: %v", err)
		}
	})

	// Valid --purge --dry-run prints rm -rf for meshvpn dirs without deleting them.
	stdout, stderr, err := runBashScript(t, script, env, "--dry-run", "--destdir", base, "--purge")
	if err != nil {
		t.Fatalf("valid --purge --dry-run failed: %v\nstdout:\n%s\nstderr:\n%s", err, stdout, stderr)
	}
	for _, want := range []string{
		"[dry-run] rm -rf " + filepath.Join(base, "etc/meshvpn"),
		"[dry-run] rm -rf " + filepath.Join(base, "var/lib/meshvpn"),
	} {
		if !strings.Contains(stdout, want) {
			t.Fatalf("missing %q in stdout:\n%s", want, stdout)
		}
	}
	for _, s := range []string{goodCfgSentinel, goodStateSentinel} {
		if _, err := os.Stat(s); err != nil {
			t.Fatalf("dry-run deleted sentinel %s: %v", s, err)
		}
	}

	// Without --purge, config and state dirs are kept.
	stdout, stderr, err = runBashScript(t, script, env, "--dry-run", "--destdir", base)
	if err != nil {
		t.Fatalf("uninstall --dry-run failed: %v\nstdout:\n%s\nstderr:\n%s", err, stdout, stderr)
	}
	if strings.Contains(stdout, "rm -rf") {
		t.Fatalf("unexpected rm -rf without --purge:\n%s", stdout)
	}
	if !strings.Contains(stdout, "pass --purge to remove them") {
		t.Fatalf("missing kept notice:\n%s", stdout)
	}
}

func TestSystemdStagedUninstallRemovesBootUnitAndState(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("systemd packaging scripts require Unix/bash")
	}
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("bash not installed")
	}

	env := safeScriptEnv(t)
	installScript := filepath.Join("systemd", "install.sh")
	uninstallScript := filepath.Join("systemd", "uninstall.sh")

	srcDir := t.TempDir()
	fakeBin := filepath.Join(srcDir, "meshvpn")
	if err := os.WriteFile(fakeBin, []byte("stub\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	staged := t.TempDir()
	if out, errOut, err := runBashScript(t, installScript, env,
		"--destdir", staged, "--binary", fakeBin); err != nil {
		t.Fatalf("staged install failed: %v\nstdout:\n%s\nstderr:\n%s", err, out, errOut)
	}
	// The local API socket needs its group: created from sysusers.d in an
	// image, and joined by the service so that no CAP_CHOWN is needed.
	sysusers := filepath.Join(staged, "etc/sysusers.d/meshvpn.conf")
	for file, want := range map[string]string{
		sysusers: "g meshvpn -\n",
		filepath.Join(staged, "etc/systemd/system/meshvpn.service.d/10-meshvpn.conf"): "\nSupplementaryGroups=meshvpn\n",
	} {
		b, err := os.ReadFile(file) //nolint:gosec // temp test file
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(b), want) {
			t.Fatalf("%s missing %q:\n%s", file, want, b)
		}
	}
	killswitchFile := filepath.Join(staged, "var/lib/meshvpn/killswitch.nft")
	if err := os.WriteFile(killswitchFile, []byte("table inet meshvpn_client {}\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	if out, errOut, err := runBashScript(t, uninstallScript, env, "--destdir", staged); err != nil {
		t.Fatalf("staged uninstall failed: %v\nstdout:\n%s\nstderr:\n%s", err, out, errOut)
	}
	for _, rel := range []string{
		"usr/bin/meshvpn",
		"etc/systemd/system/meshvpn.service",
		"etc/systemd/system/meshvpn-boot.service",
		"etc/systemd/system/meshvpn.service.d/10-meshvpn.conf",
		"etc/systemd/system/multi-user.target.wants/meshvpn.service",
		"etc/systemd/system/sysinit.target.wants/meshvpn-boot.service",
		"var/lib/meshvpn/killswitch.nft",
		"etc/sysusers.d/meshvpn.conf",
	} {
		p := filepath.Join(staged, rel)
		if _, err := os.Lstat(p); !os.IsNotExist(err) {
			t.Fatalf("expected uninstall to remove %s, err=%v", p, err)
		}
	}
}

func findUnitDirective(unitText, key string) string {
	prefix := key + "="
	for line := range strings.SplitSeq(unitText, "\n") {
		trimmed := strings.TrimSpace(line)
		if after, ok := strings.CutPrefix(trimmed, prefix); ok {
			return after
		}
	}
	return ""
}

func findUnitSectionDirective(unitText, section, key string) string {
	target := "[" + section + "]"
	inSection := false
	prefix := key + "="
	for line := range strings.SplitSeq(unitText, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "[") && strings.HasSuffix(trimmed, "]") {
			inSection = trimmed == target
			continue
		}
		if !inSection || strings.HasPrefix(trimmed, "#") {
			continue
		}
		if after, ok := strings.CutPrefix(trimmed, prefix); ok {
			return after
		}
	}
	return ""
}

func containsWord(line, want string) bool {
	for w := range strings.FieldsSeq(line) {
		if w == want {
			return true
		}
	}
	return false
}

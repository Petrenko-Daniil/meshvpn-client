package packaging

import (
	"os"
	"strings"
	"testing"
)

// No PowerShell in CI for Linux: these check that the upgrade and start
// safeguards of install.ps1 are present.
func TestWindowsInstallSafeguards(t *testing.T) {
	b, err := os.ReadFile("windows/install.ps1")
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	for _, want := range []string{
		// An older exe ignores --keep-kill-switch and would open the
		// network: it is detected without running it and killed instead.
		"Test-SupportsKeepKillSwitch",
		"Stop-LegacyService",
		"Set-Service -Name $Name -StartupType Disabled",
		// "Installed and started" only after `up` really came up.
		"Wait-VpnUp",
		"status --state-dir $StateDir --json",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("install.ps1 lacks %q", want)
		}
	}
	// The marker the detection looks for must be what the new binary has.
	src, err := os.ReadFile("../cmd/meshvpn/service_windows.go")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(src), `"keep-kill-switch"`) || !strings.Contains(s, `.Contains('keep-kill-switch')`) {
		t.Error("detection string out of step with the binary")
	}
}

package service

import (
	"slices"
	"strings"
	"testing"
	"time"
)

func TestDefaultRecoveryPolicy(t *testing.T) {
	p := DefaultRecoveryPolicy()
	if len(p.Actions) != DefaultRestartAttempts {
		t.Fatalf("actions len = %d, want %d", len(p.Actions), DefaultRestartAttempts)
	}
	if len(p.Actions) == 0 {
		t.Fatal("recovery policy has no actions")
	}
	for i, a := range p.Actions {
		if a.Kind != RecoveryRestart {
			t.Errorf("action[%d].Kind = %d, want RecoveryRestart (%d)", i, a.Kind, RecoveryRestart)
		}
		if a.Delay != 5*time.Second {
			t.Errorf("action[%d].Delay = %v, want 5s", i, a.Delay)
		}
	}
	if p.ResetPeriodSeconds != 24*60*60 {
		t.Errorf("ResetPeriodSeconds = %d, want %d", p.ResetPeriodSeconds, 24*60*60)
	}
	if !p.OnNonCrashFailures {
		t.Error("OnNonCrashFailures = false, want true")
	}

	// Each call returns an independent slice.
	p.Actions[0].Delay = time.Minute
	p2 := DefaultRecoveryPolicy()
	if p2.Actions[0].Delay != DefaultRestartDelay {
		t.Fatalf("mutated slice affected next DefaultRecoveryPolicy call: got %v", p2.Actions[0].Delay)
	}
}

func TestServiceConstantsAndConfig(t *testing.T) {
	if DefaultName != "MeshVPN" {
		t.Errorf("DefaultName = %q, want MeshVPN", DefaultName)
	}
	if !strings.HasPrefix(StateDirSDDL, "D:P") {
		t.Errorf("StateDirSDDL %q must use a protected DACL (D:P)", StateDirSDDL)
	}
	for _, ace := range []string{"(A;OICI;FA;;;SY)", "(A;OICI;FA;;;BA)"} {
		if !strings.Contains(StateDirSDDL, ace) {
			t.Errorf("StateDirSDDL %q missing ACE %q", StateDirSDDL, ace)
		}
	}

	cfg := Config{
		Name:        DefaultName,
		DisplayName: "MeshVPN client",
		Description: "MeshVPN system-wide tunnel with kill switch (meshvpn up).",
		Exe:         `C:\Program Files\MeshVPN\meshvpn.exe`,
		Args:        []string{"up", "--lan", "auto"},
	}
	if cfg.Name != DefaultName || !slices.Equal(cfg.Args, []string{"up", "--lan", "auto"}) {
		t.Fatalf("unexpected config: %+v", cfg)
	}
}

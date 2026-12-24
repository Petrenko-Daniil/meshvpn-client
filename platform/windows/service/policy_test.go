package service

import (
	"errors"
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

func TestWithBFEDependency(t *testing.T) {
	orig := []string{"RpcSs", "nsi"}
	got, changed := withBFEDependency(orig)
	if !changed {
		t.Fatal("expected changed=true when BFE is missing")
	}
	if !slices.Equal(got, []string{"RpcSs", "nsi", "BFE"}) {
		t.Fatalf("got %v, want [RpcSs nsi BFE]", got)
	}
	if !slices.Equal(orig, []string{"RpcSs", "nsi"}) {
		t.Fatalf("input slice mutated: %v", orig)
	}

	emptyGot, changed := withBFEDependency(nil)
	if !changed || !slices.Equal(emptyGot, []string{"BFE"}) {
		t.Fatalf("nil deps -> (%v, %v), want ([BFE], true)", emptyGot, changed)
	}

	for _, existing := range [][]string{{"BFE"}, {"bfe"}, {"RpcSs", "Bfe"}} {
		same, changed := withBFEDependency(existing)
		if changed || !slices.Equal(same, existing) {
			t.Errorf("withBFEDependency(%v) = (%v, %v), want unchanged", existing, same, changed)
		}
	}
}

func TestEnsureBFEDependencyWith(t *testing.T) {
	var saved []string
	updated, err := ensureBFEDependencyWith(
		func() ([]string, error) { return []string{"RpcSs"}, nil },
		func(deps []string) error {
			saved = deps
			return nil
		},
	)
	if err != nil || !updated {
		t.Fatalf("got (%v, %v), want (true, nil)", updated, err)
	}
	if !slices.Equal(saved, []string{"RpcSs", "BFE"}) {
		t.Fatalf("saved = %v, want [RpcSs BFE]", saved)
	}

	called := false
	updated, err = ensureBFEDependencyWith(
		func() ([]string, error) { return []string{"bfe"}, nil },
		func([]string) error {
			called = true
			return nil
		},
	)
	if err != nil || updated || called {
		t.Fatalf("existing BFE should be no-op: updated=%v err=%v called=%v", updated, err, called)
	}

	wantErr := errTestSentinel
	if _, err := ensureBFEDependencyWith(
		func() ([]string, error) { return nil, wantErr },
		func([]string) error { return nil },
	); !errors.Is(err, wantErr) {
		t.Fatalf("get error = %v, want %v", err, wantErr)
	}
	if _, err := ensureBFEDependencyWith(
		func() ([]string, error) { return nil, nil },
		func([]string) error { return wantErr },
	); !errors.Is(err, wantErr) {
		t.Fatalf("set error = %v, want %v", err, wantErr)
	}
}

func TestEncodeDependenciesBlock(t *testing.T) {
	got, err := encodeDependenciesBlock([]string{"RpcSs", "", "BFE"})
	if err != nil {
		t.Fatalf("encodeDependenciesBlock: %v", err)
	}
	want := []uint16{'R', 'p', 'c', 'S', 's', 0, 'B', 'F', 'E', 0, 0}
	if !slices.Equal(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	if empty, err := encodeDependenciesBlock(nil); err != nil || empty != nil {
		t.Fatalf("nil deps = (%v, %v), want (nil, nil)", empty, err)
	}
	if _, err := encodeDependenciesBlock([]string{"bad\x00dep"}); err == nil {
		t.Fatal("expected error for embedded NUL in dependency name")
	}
}

func TestValidateConfig(t *testing.T) {
	valid := Config{
		Name: DefaultName,
		Exe:  `C:\Program Files\MeshVPN\meshvpn.exe`,
		Args: []string{"up", "--lan", "auto"},
	}
	if err := validateConfig(valid); err != nil {
		t.Fatalf("valid config rejected: %v", err)
	}
	for name, bad := range map[string]Config{
		"empty_name": {Exe: valid.Exe},
		"nul_name":   {Name: "Mesh\x00VPN", Exe: valid.Exe},
		"empty_exe":  {Name: valid.Name},
		"nul_exe":    {Name: valid.Name, Exe: "mesh\x00.exe"},
		"nul_arg":    {Name: valid.Name, Exe: valid.Exe, Args: []string{"up", "--tun\x00"}},
	} {
		if err := validateConfig(bad); err == nil {
			t.Errorf("validateConfig(%s) = nil, want error", name)
		}
	}
}

var errTestSentinel = &sentinelErr{"boom"}

type sentinelErr struct{ msg string }

func (e *sentinelErr) Error() string { return e.msg }

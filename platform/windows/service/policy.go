// Package service defines the Windows service configuration and recovery
// policy shared across platforms, plus the Windows SCM implementation in
// service_windows.go.
package service

import (
	"errors"
	"strings"
	"time"
	"unicode/utf16"
)

// DefaultName is the service name.
const DefaultName = "MeshVPN"

// BFEDependency is the Windows Base Filtering Engine service name that MeshVPN
// depends on so persistent WFP filters are active before MeshVPN starts.
const BFEDependency = "BFE"

// StateDirSDDL restricts the service state directory to NT AUTHORITY\SYSTEM
// and BUILTIN\Administrators with a protected DACL (blocking inheritance from
// %ProgramData%), inherited by all files and subdirectories inside it.
// Per docs/CLIENT.md §11.5, the Windows service owns its state directory
// exclusively: a non-elevated CLI cannot share it once the service tightens it
// and must either run elevated or use a separate directory.
const StateDirSDDL = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"

// Default auto-restart policy parameters (docs/CLIENT.md §11.5).
// Windows SCM repeats the last action in the slice for failures beyond its
// length, so listing Restart gives a 5 s restart on every failure.
const (
	DefaultRestartDelay       = 5 * time.Second
	DefaultRestartAttempts    = 3
	DefaultResetPeriodSeconds = uint32(24 * 60 * 60)
)

// StopReason reports why the service control manager asked the service to stop.
type StopReason uint8

const (
	// StopUser is an explicit service stop (sc stop, meshvpn service stop, uninstall).
	StopUser StopReason = iota + 1
	// StopShutdown is a system shutdown or reboot (SERVICE_CONTROL_SHUTDOWN).
	StopShutdown
)

// Config describes the service to install.
type Config struct {
	Name        string
	DisplayName string
	Description string
	// Exe is the full path of meshvpn.exe; Args follow it (e.g. "up",
	// "--paths", ...).
	Exe  string
	Args []string
}

func validateConfig(c Config) error {
	if c.Name == "" {
		return errors.New("service: Name is required")
	}
	if strings.ContainsRune(c.Name, 0) {
		return errors.New("service: Name contains NUL byte")
	}
	if c.Exe == "" {
		return errors.New("service: Exe is required")
	}
	if strings.ContainsRune(c.Exe, 0) {
		return errors.New("service: Exe contains NUL byte")
	}
	for _, a := range c.Args {
		if strings.ContainsRune(a, 0) {
			return errors.New("service: argument contains NUL byte")
		}
	}
	return nil
}

// RecoveryActionKind identifies an SCM failure recovery action.
type RecoveryActionKind uint8

const (
	// RecoveryRestart restarts the service after Delay.
	RecoveryRestart RecoveryActionKind = iota + 1
)

// RecoveryAction is one failure recovery action.
type RecoveryAction struct {
	Kind  RecoveryActionKind
	Delay time.Duration
}

// RecoveryPolicy describes the SCM failure recovery configuration applied
// when installing the service.
type RecoveryPolicy struct {
	Actions            []RecoveryAction
	ResetPeriodSeconds uint32
	OnNonCrashFailures bool
}

// DefaultRecoveryPolicy returns the service recovery policy: restart 5 s
// after a crash or a non-zero exit (three entries, reset daily).
func DefaultRecoveryPolicy() RecoveryPolicy {
	actions := make([]RecoveryAction, DefaultRestartAttempts)
	for i := range actions {
		actions[i] = RecoveryAction{
			Kind:  RecoveryRestart,
			Delay: DefaultRestartDelay,
		}
	}
	return RecoveryPolicy{
		Actions:            actions,
		ResetPeriodSeconds: DefaultResetPeriodSeconds,
		OnNonCrashFailures: true,
	}
}

// withBFEDependency returns deps with BFEDependency appended when not already
// present (case-insensitive), without mutating the input slice.
func withBFEDependency(deps []string) ([]string, bool) {
	for _, d := range deps {
		if strings.EqualFold(d, BFEDependency) {
			return deps, false
		}
	}
	out := make([]string, len(deps)+1)
	copy(out, deps)
	out[len(deps)] = BFEDependency
	return out, true
}

// ensureBFEDependencyWith reads the current dependencies via get and calls set
// only when BFEDependency is missing.
func ensureBFEDependencyWith(get func() ([]string, error), set func([]string) error) (bool, error) {
	deps, err := get()
	if err != nil {
		return false, err
	}
	updated, changed := withBFEDependency(deps)
	if !changed {
		return false, nil
	}
	if err := set(updated); err != nil {
		return false, err
	}
	return true, nil
}

// encodeDependenciesBlock encodes service dependency names as the
// double-null-terminated UTF-16 multi-string expected by ChangeServiceConfig.
func encodeDependenciesBlock(deps []string) ([]uint16, error) {
	var b strings.Builder
	for _, d := range deps {
		if d == "" {
			continue
		}
		if strings.ContainsRune(d, 0) {
			return nil, errors.New("service: dependency name contains NUL byte")
		}
		b.WriteString(d)
		b.WriteByte(0)
	}
	if b.Len() == 0 {
		return nil, nil
	}
	b.WriteByte(0)
	return utf16.Encode([]rune(b.String())), nil
}

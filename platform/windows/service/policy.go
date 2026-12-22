// Package service defines the Windows service configuration and recovery
// policy shared across platforms, plus the Windows SCM implementation in
// service_windows.go.
package service

import "time"

// DefaultName is the service name.
const DefaultName = "MeshVPN"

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

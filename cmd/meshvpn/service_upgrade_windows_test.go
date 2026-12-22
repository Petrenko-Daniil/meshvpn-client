//go:build windows

package main

import (
	"syscall"
	"testing"

	"meshvpn.local/client/platform/windows/service"
)

// A user Stop is a clean stop unless an upgrade marker asks to keep the
// kill switch; a system shutdown always keeps it armed.
func TestStopSignal(t *testing.T) {
	cases := []struct {
		name   string
		reason service.StopReason
		marker bool
		want   any
	}{
		{"user stop", service.StopUser, false, syscall.SIGTERM},
		{"user stop during upgrade", service.StopUser, true, sigShutdown},
		{"shutdown", service.StopShutdown, false, sigShutdown},
		{"shutdown during upgrade", service.StopShutdown, true, sigShutdown},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := stopSignal(c.reason, c.marker); got != c.want {
				t.Fatalf("stopSignal(%v, %v) = %v, want %v", c.reason, c.marker, got, c.want)
			}
		})
	}
}

func TestKeepKillSwitchArg(t *testing.T) {
	for _, args := range [][]string{nil, {"--keep-kill-switch"}, {"-keep-kill-switch"}} {
		if _, err := keepKillSwitchArg(args); err != nil {
			t.Fatalf("keepKillSwitchArg(%q): %v", args, err)
		}
	}
	keep, err := keepKillSwitchArg([]string{"--keep-kill-switch"})
	if err != nil || !keep {
		t.Fatalf("keep flag not recognized: keep=%v err=%v", keep, err)
	}
	keep, err = keepKillSwitchArg(nil)
	if err != nil || keep {
		t.Fatalf("empty args must not keep the kill switch: keep=%v err=%v", keep, err)
	}
	if _, err := keepKillSwitchArg([]string{"--force"}); err == nil {
		t.Fatal("unknown argument accepted")
	}
}

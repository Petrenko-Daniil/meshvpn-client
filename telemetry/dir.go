package telemetry

import (
	"os"
	"path/filepath"
	"strings"
)

// DefaultDir returns the default telemetry directory for the current process
// (spec/telemetry/README.md §2):
//  1. $STATE_DIRECTORY/telemetry when set (systemd StateDirectory=meshvpn)
//  2. /var/lib/meshvpn/telemetry when running as root (euid == 0)
//  3. $XDG_STATE_HOME/meshvpn/telemetry (or $HOME/.local/state/meshvpn/telemetry)
func DefaultDir() string {
	return defaultDir(os.Getenv, os.Geteuid, os.UserHomeDir)
}

func defaultDir(getenv func(string) string, geteuid func() int, userHome func() (string, error)) string {
	if sd := getenv("STATE_DIRECTORY"); sd != "" {
		// systemd may join multiple StateDirectory paths with ':'.
		first, _, _ := strings.Cut(sd, ":")
		if first != "" {
			return filepath.Join(first, "telemetry")
		}
	}
	if geteuid() == 0 {
		return "/var/lib/meshvpn/telemetry"
	}
	if xdg := getenv("XDG_STATE_HOME"); xdg != "" {
		return filepath.Join(xdg, "meshvpn", "telemetry")
	}
	if home, err := userHome(); err == nil && home != "" {
		return filepath.Join(home, ".local", "state", "meshvpn", "telemetry")
	}
	return filepath.Join(os.TempDir(), "meshvpn-telemetry")
}

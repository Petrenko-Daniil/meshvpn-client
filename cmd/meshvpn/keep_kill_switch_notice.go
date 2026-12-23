package main

import (
	"io"
	"time"
)

// keepKillSwitchStopNotice is the line `service stop --keep-kill-switch`
// prints. The kill switch is only armed by a tunnel that is up: a service that
// is stopped while disconnected has nothing to keep, so the line says so.
func keepKillSwitchStopNotice(tunnelUp bool) string {
	if tunnelUp {
		return "service stopped; the kill switch stays armed until the new service starts or `meshvpn down` runs"
	}
	return "service stopped; no tunnel is up, so no kill switch is armed and none is kept"
}

// keepKillSwitchUninstallNotice is the line `service uninstall
// --keep-kill-switch` prints. As for stop, the kill switch is only kept when a
// tunnel was up before the service was removed.
func keepKillSwitchUninstallNotice(tunnelUp bool) string {
	if tunnelUp {
		return "service removed; the kill switch stays armed until the new service starts or `meshvpn down` runs"
	}
	return "service removed; no tunnel is up, so no kill switch is armed and none is kept"
}

// tunnelUpAt reports whether a tunnel is up according to the status file in
// stateDir (the same check doctor uses for a running `up`).
func tunnelUpAt(stateDir string, now time.Time, alive func(int) bool) bool {
	return isTUNRunning(stateDir, now, alive)
}

// writeKeepKillSwitchUninstallNotice prints the uninstall notice for a
// removal that was asked to keep the kill switch.
func writeKeepKillSwitchUninstallNotice(w io.Writer, tunnelUp bool) {
	_, _ = io.WriteString(w, keepKillSwitchUninstallNotice(tunnelUp)+"\n")
}

// writeKeepKillSwitchStopNotice prints the notice for a stop that was asked to
// keep the kill switch, based on the tunnel state read before the stop.
func writeKeepKillSwitchStopNotice(w io.Writer, tunnelUp bool) {
	_, _ = io.WriteString(w, keepKillSwitchStopNotice(tunnelUp)+"\n")
}

//go:build windows

package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"

	"meshvpn.local/client/platform/linux/sysexec"
	"meshvpn.local/client/platform/windows/service"
	winsession "meshvpn.local/client/platform/windows/session"
	"meshvpn.local/client/platform/windows/wfp"
)

const serviceTimeout = 60 * time.Second

// keepKillSwitchMarker is a file in the data directory written by `meshvpn
// service stop --keep-kill-switch` and `service uninstall --keep-kill-switch`
// (the installer's upgrade path). While it exists, a Stop from the service
// manager is handled like a system shutdown: `up` leaves the kill switch
// armed instead of opening the network, so an upgrade never leaves the host
// unprotected. The service removes the marker when it starts, so a leftover
// marker cannot change a later user stop.
const keepKillSwitchMarker = "keep-kill-switch"

// stopSignal returns the signal `up` gets for a service manager stop. A user
// Stop is a clean stop (SIGTERM, kill switch removed) unless the upgrade
// marker is present; a system shutdown always keeps the kill switch armed.
func stopSignal(reason service.StopReason, markerPresent bool) os.Signal {
	if reason == service.StopShutdown || (reason == service.StopUser && markerPresent) {
		return sigShutdown
	}
	return syscall.SIGTERM
}

// runAsService serves the service control manager when the process was
// started by it: the configured arguments ("up ...") are dispatched as on
// the command line, a Stop request is delivered to `up` as SIGTERM (a
// clean stop, or a kill-switch-keeping stop when the upgrade marker is set),
// and the log goes to %ProgramData%\MeshVPN\meshvpn.log.
// The state directory under %ProgramData% (and any configured --state-dir)
// is created or tightened to SYSTEM and Administrators before opening files.
func runAsService(args []string) (bool, int) {
	if is, err := service.IsService(); err != nil || !is {
		return false, 0
	}
	data := dataDir()
	if err := service.EnsureDir(data); err != nil {
		_, _ = fmt.Fprintf(os.Stderr, "meshvpn service: %v\n", err)
		return true, 1
	}
	// A new service run ends any upgrade hand-over: from now on a Stop
	// is a user stop again.
	_ = os.Remove(filepath.Join(data, keepKillSwitchMarker))
	logw := io.Discard
	if lf, err := os.OpenFile(filepath.Join(data, "meshvpn.log"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600); err == nil { //nolint:gosec // fixed name in restricted data dir
		defer func() { _ = lf.Close() }()
		logw = lf
	}
	if stateDir := stateDirFromArgs(args, data); !sameWindowsPath(stateDir, data) {
		if err := service.EnsureDir(stateDir); err != nil {
			_, _ = fmt.Fprintf(logw, "meshvpn service: %v\n", err)
			return true, 1
		}
	}
	serviceStop = make(chan os.Signal, 1)
	code := 0
	err := service.RunWithReason(service.DefaultName, func(stop <-chan service.StopReason) error {
		done := make(chan struct{})
		defer close(done)
		go func() {
			select {
			case reason := <-stop:
				_, statErr := os.Stat(filepath.Join(data, keepKillSwitchMarker))
				serviceStop <- stopSignal(reason, statErr == nil)
			case <-done:
			}
		}()
		if code = dispatch(args, logw, logw); code != 0 {
			// The WFP filters are persistent and there is no console: the
			// log is where the operator finds the way back online.
			exe, _ := os.Executable()
			_, _ = fmt.Fprintf(logw, "meshvpn service: up failed; the kill switch may still block the network. "+
				"To open it run from an elevated PowerShell: & '%s' down\n", exe)
			return fmt.Errorf("exit code %d", code)
		}
		return nil
	})
	if err != nil {
		_, _ = fmt.Fprintf(logw, "meshvpn service: %v\n", err)
		return true, 1
	}
	return true, code
}

// cmdService manages the Windows service:
//
//	meshvpn service install [up flags...]
//	meshvpn service uninstall [--keep-kill-switch]
//	meshvpn service start
//	meshvpn service stop [--keep-kill-switch]
//
// --keep-kill-switch is for the installer's upgrade: the kill switch stays
// armed while the service is replaced, and the network is not opened until
// the new service starts or `meshvpn down` runs.
func cmdService(args []string, stderr io.Writer) error {
	if len(args) == 0 {
		return errors.New("usage: meshvpn service install [up flags...] | uninstall [--keep-kill-switch] | start | stop [--keep-kill-switch]")
	}
	switch args[0] {
	case "install":
		exe, err := os.Executable()
		if err != nil {
			return err
		}
		data := dataDir()
		if err := service.EnsureDir(data); err != nil {
			return err
		}
		if stateDir := stateDirFromArgs(args[1:], data); !sameWindowsPath(stateDir, data) {
			if err := service.EnsureDir(stateDir); err != nil {
				return err
			}
		}
		upArgs, err := absRulesArg(args[1:], filepath.Abs)
		if err != nil {
			return err
		}
		if err := service.Install(service.Config{
			Name:        service.DefaultName,
			DisplayName: "MeshVPN client",
			Description: "MeshVPN system-wide tunnel with kill switch (meshvpn up).",
			Exe:         exe,
			Args:        append([]string{"up"}, upArgs...),
		}); err != nil {
			return err
		}
		recordIPCOperator(data, stderr)
		_, _ = fmt.Fprintf(stderr, "installed %s (automatic start); start it with `meshvpn service start`\n", service.DefaultName)
		return nil
	case "uninstall":
		keep, err := keepKillSwitchArg(args[1:])
		if err != nil {
			return err
		}
		if keep {
			// Read the tunnel state before the removal: stopping the
			// service takes the running `up` down.
			up := tunnelUpAt(resolveStateDir(""), time.Now().UTC(), processAlive)
			// The service is stopped with the kill switch armed and
			// nothing is removed: the new service takes the kill switch over
			// when it starts (or `meshvpn down` opens the network).
			if err := stopKeepingKillSwitch(func() error {
				return service.Uninstall(service.DefaultName, serviceTimeout)
			}); err != nil {
				return err
			}
			writeKeepKillSwitchUninstallNotice(stderr, up)
			return nil
		}
		if err := service.Uninstall(service.DefaultName, serviceTimeout); err != nil {
			return err
		}
		// A stopped service leaves nothing after a clean stop; this
		// removes what a crashed run left.
		return cleanupAfterUninstall(resolveStateDir(""), func(ctx context.Context) error {
			return winsession.Down(ctx, sysexec.Exec{}, wfp.Firewall{}, filepath.Join(dataDir(), "routes.json"))
		})
	case "start":
		return service.Start(service.DefaultName, serviceTimeout)
	case "stop":
		keep, err := keepKillSwitchArg(args[1:])
		if err != nil {
			return err
		}
		if keep {
			// Read the tunnel state before the stop: the stop itself
			// takes the running `up` down.
			up := tunnelUpAt(resolveStateDir(""), time.Now().UTC(), processAlive)
			if err := stopKeepingKillSwitch(func() error {
				return service.Stop(service.DefaultName, serviceTimeout)
			}); err != nil {
				return err
			}
			writeKeepKillSwitchStopNotice(stderr, up)
			return nil
		}
		return service.Stop(service.DefaultName, serviceTimeout)
	}
	return fmt.Errorf("unknown service command %q", args[0])
}

// keepKillSwitchArg parses the optional --keep-kill-switch of stop and
// uninstall; any other argument is an error.
func keepKillSwitchArg(args []string) (bool, error) {
	keep := false
	for _, a := range args {
		switch a {
		case "--keep-kill-switch", "-keep-kill-switch":
			keep = true
		default:
			return false, fmt.Errorf("unexpected argument %q", a)
		}
	}
	return keep, nil
}

// cleanupAfterUninstall takes the same up.lock that `up` and `down` use
// before running downFn, so uninstalling a stopped service does not strip the
// kill switch out from under a live console `meshvpn up`.
func cleanupAfterUninstall(stateDir string, downFn func(context.Context) error) error {
	hostLk, err := takeHostLock(hostRoleDown, nil, hostLockWait)
	defer hostLk.release()
	var lock *upLock
	if err == nil {
		lock, err = acquireUpLock(stateDir)
	}
	if err != nil {
		if errors.Is(err, errUpRunning) {
			if pid := liveStatusPID(stateDir); pid > 0 {
				return fmt.Errorf("service removed, but cleanup was skipped: meshvpn up is still running (pid %d); stop it first, then run `meshvpn down` to remove leftovers", pid)
			}
			return errors.New("service removed, but cleanup was skipped: meshvpn up is still running; stop it first, then run `meshvpn down` to remove leftovers")
		}
		return fmt.Errorf("service removed, but cleanup was skipped: %w (run `meshvpn down` after stopping meshvpn up)", err)
	}
	defer lock.release()
	ctx, cancel := context.WithTimeout(context.Background(), sysTimeout)
	defer cancel()
	return downFn(ctx)
}

// stopKeepingKillSwitch runs fn (a service stop) with the upgrade marker set,
// so the running `up` keeps the kill switch armed. If fn fails, the marker is
// removed again: a service that is still running then keeps user-stop
// semantics.
func stopKeepingKillSwitch(fn func() error) error {
	data := dataDir()
	if err := service.EnsureDir(data); err != nil {
		return err
	}
	marker := filepath.Join(data, keepKillSwitchMarker)
	if err := os.WriteFile(marker, []byte("upgrade: keep the kill switch armed\n"), 0o600); err != nil {
		return fmt.Errorf("write upgrade marker: %w", err)
	}
	if err := fn(); err != nil {
		_ = os.Remove(marker)
		return err
	}
	return nil
}

// stateDirFromArgs extracts --state-dir (or -state-dir) from service `up`
// arguments, returning fallback when absent or empty.
func stateDirFromArgs(args []string, fallback string) string {
	val := fallback
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			break
		}
		if a == "--state-dir" || a == "-state-dir" {
			if i+1 < len(args) && args[i+1] != "" {
				val = args[i+1]
				i++
			}
			continue
		}
		for _, pfx := range []string{"--state-dir=", "-state-dir="} {
			if v, ok := strings.CutPrefix(a, pfx); ok && v != "" {
				val = v
				break
			}
		}
	}
	return val
}

// absRulesArg returns a copy of args with every non-empty --rules (or -rules)
// flag value before "--" resolved to an absolute path using abs. Services run
// with System32 as their working directory, so relative paths would fail at start.
func absRulesArg(args []string, abs func(string) (string, error)) ([]string, error) {
	out := slices.Clone(args)
	for i := 0; i < len(out); i++ {
		a := out[i]
		if a == "--" {
			break
		}
		if a == "--rules" || a == "-rules" {
			if i+1 < len(out) && out[i+1] != "" {
				p, err := abs(out[i+1])
				if err != nil {
					return nil, fmt.Errorf("--rules: %w", err)
				}
				out[i+1] = p
				i++
			}
			continue
		}
		for _, pfx := range []string{"--rules=", "-rules="} {
			if v, ok := strings.CutPrefix(a, pfx); ok && v != "" {
				p, err := abs(v)
				if err != nil {
					return nil, fmt.Errorf("--rules: %w", err)
				}
				out[i] = pfx + p
				break
			}
		}
	}
	return out, nil
}

func sameWindowsPath(a, b string) bool {
	return strings.EqualFold(filepath.Clean(a), filepath.Clean(b))
}

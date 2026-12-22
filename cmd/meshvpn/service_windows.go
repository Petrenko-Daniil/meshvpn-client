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

// runAsService serves the service control manager when the process was
// started by it: the configured arguments ("up ...") are dispatched as on
// the command line, a Stop request is delivered to `up` as SIGTERM (a
// clean stop), and the log goes to %ProgramData%\MeshVPN\meshvpn.log.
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
				if reason == service.StopShutdown {
					serviceStop <- sigShutdown
				} else {
					serviceStop <- syscall.SIGTERM
				}
			case <-done:
			}
		}()
		if code = dispatch(args, logw, logw); code != 0 {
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
//	meshvpn service uninstall
//	meshvpn service start
//	meshvpn service stop
func cmdService(args []string, stderr io.Writer) error {
	if len(args) == 0 {
		return errors.New("usage: meshvpn service install [up flags...] | uninstall | start | stop")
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
		_, _ = fmt.Fprintf(stderr, "installed %s (automatic start); start it with `meshvpn service start`\n", service.DefaultName)
		return nil
	case "uninstall":
		if err := service.Uninstall(service.DefaultName, serviceTimeout); err != nil {
			return err
		}
		// A stopped service leaves nothing after a clean stop; this
		// removes what a crashed run left.
		ctx, cancel := context.WithTimeout(context.Background(), sysTimeout)
		defer cancel()
		return winsession.Down(ctx, sysexec.Exec{}, wfp.Firewall{}, filepath.Join(dataDir(), "routes.json"))
	case "start":
		return service.Start(service.DefaultName, serviceTimeout)
	case "stop":
		return service.Stop(service.DefaultName, serviceTimeout)
	}
	return fmt.Errorf("unknown service command %q", args[0])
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

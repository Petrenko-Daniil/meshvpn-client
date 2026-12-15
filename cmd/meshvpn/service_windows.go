//go:build windows

package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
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
func runAsService(args []string) (bool, int) {
	if is, err := service.IsService(); err != nil || !is {
		return false, 0
	}
	logw := io.Discard
	if err := os.MkdirAll(dataDir(), 0o750); err == nil {
		lf, err := os.OpenFile(filepath.Join(dataDir(), "meshvpn.log"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
		if err == nil {
			defer func() { _ = lf.Close() }()
			logw = lf
		}
	}
	serviceStop = make(chan os.Signal, 1)
	code := 0
	err := service.Run(service.DefaultName, func(stop <-chan struct{}) error {
		go func() {
			<-stop
			serviceStop <- syscall.SIGTERM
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
		if err := service.Install(service.Config{
			Name:        service.DefaultName,
			DisplayName: "MeshVPN client",
			Description: "MeshVPN system-wide tunnel with kill switch (meshvpn up).",
			Exe:         exe,
			Args:        append([]string{"up"}, args[1:]...),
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

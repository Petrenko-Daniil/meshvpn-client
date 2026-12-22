//go:build windows

// Package service runs `meshvpn up` as a Windows service, the counterpart
// of the systemd unit on Linux (client/packaging/systemd): automatic start
// at boot, restart on failure, a clean stop on `meshvpn service stop` or
// shutdown.
//
// Crash semantics follow the kill switch (client/platform/windows/wfp):
// the WFP filters are persistent, so between a crash and the restart by
// the service manager the host stays closed, and the restarted process
// takes the filters over atomically. A clean stop removes them.
//
// It uses golang.org/x/sys/windows/svc and svc/mgr, part of the
// golang.org/x/sys module the client already requires.
package service

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

// privateFileSDDLBase restricts an individual state file to
// NT AUTHORITY\SYSTEM and BUILTIN\Administrators with a protected DACL.
const privateFileSDDLBase = "D:P(A;;FA;;;SY)(A;;FA;;;BA)"

// EnsureDir creates dir (and any missing parents) and applies StateDirSDDL.
// A newly created leaf directory receives the restricted DACL at creation time
// so it never briefly inherits permissive %ProgramData% permissions. Existing
// directories are checked not to be reparse points before their DACL is set.
//
// Per docs/CLIENT.md §11.5, the service owns its state directory strictly
// (SYSTEM and Administrators only). Existing user ACEs are intentionally not
// preserved; a non-elevated CLI cannot share the service state directory once
// EnsureDir runs and must either run elevated or use a separate directory.
func EnsureDir(dir string) error {
	return ensureDirWithSDDL(dir, StateDirSDDL, true)
}

// EnsurePrivateDir ensures dir exists as a real (non-reparse-point) directory.
// If dir does not exist yet, it is created with a protected DACL restricting
// access to NT AUTHORITY\SYSTEM and BUILTIN\Administrators (plus the current
// user SID when not running as SYSTEM or with an enabled Administrators group).
// If dir already exists, its ACL is never modified—callers protect individual
// files they create via CreatePrivateFile or OpenPrivateFile so a pre-existing
// home, temp, or shared directory is never locked down.
func EnsurePrivateDir(dir string) error {
	sddl, err := privateSDDL(StateDirSDDL, "OICI")
	if err != nil {
		return err
	}
	return ensureDirWithSDDL(dir, sddl, false)
}

// CreatePrivateFile creates a new file at path exclusively (CREATE_NEW) with a
// protected restrictive DACL (SYSTEM and Administrators, plus the current user
// SID when not running as SYSTEM or with an enabled Administrators group). It
// never modifies the parent directory's ACL.
func CreatePrivateFile(path string) (*os.File, error) {
	return openPrivateFile(path, windows.GENERIC_WRITE, windows.CREATE_NEW)
}

// OpenPrivateFile opens or creates path for read/write (OPEN_ALWAYS). When a
// new file is created, it receives the same protected restrictive DACL as
// CreatePrivateFile; when the file already exists, Windows preserves its
// existing ACL and the parent directory's ACL is never modified.
func OpenPrivateFile(path string) (*os.File, error) {
	return openPrivateFile(path, windows.GENERIC_READ|windows.GENERIC_WRITE, windows.OPEN_ALWAYS)
}

func openPrivateFile(path string, access, creation uint32) (*os.File, error) {
	if path == "" {
		return nil, errors.New("service: private file path is empty")
	}
	sddl, err := privateSDDL(privateFileSDDLBase, "")
	if err != nil {
		return nil, err
	}
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return nil, fmt.Errorf("service: parse private file SDDL: %w", err)
	}
	defer runtime.KeepAlive(sd)
	dacl, _, err := sd.DACL()
	if err != nil {
		return nil, fmt.Errorf("service: private file DACL: %w", err)
	}
	if dacl == nil {
		return nil, errors.New("service: private file SDDL produced an empty DACL")
	}
	sa := &windows.SecurityAttributes{
		Length:             uint32(unsafe.Sizeof(windows.SecurityAttributes{})), //nolint:gosec // constant struct size
		SecurityDescriptor: sd,
	}
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, fmt.Errorf("service: private file path %q: %w", path, err)
	}
	h, err := windows.CreateFile(
		p,
		access,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE,
		sa,
		creation,
		windows.FILE_ATTRIBUTE_NORMAL,
		0,
	)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: path, Err: err}
	}
	return os.NewFile(uintptr(h), path), nil
}

func privateSDDL(base, flags string) (string, error) {
	tok := windows.GetCurrentProcessToken()
	tu, err := tok.GetTokenUser()
	if err != nil {
		return "", fmt.Errorf("service: query current token user: %w", err)
	}
	if tu.User.Sid.IsWellKnown(windows.WinLocalSystemSid) {
		return base, nil
	}
	groups, err := tok.GetTokenGroups()
	if err != nil {
		return "", fmt.Errorf("service: query current token groups: %w", err)
	}
	for _, g := range groups.AllGroups() {
		if g.Sid != nil && g.Sid.IsWellKnown(windows.WinBuiltinAdministratorsSid) && g.Attributes&windows.SE_GROUP_ENABLED != 0 {
			return base, nil
		}
	}
	return base + "(A;" + flags + ";FA;;;" + tu.User.Sid.String() + ")", nil
}

func ensureDirWithSDDL(dir, sddl string, tightenExisting bool) error {
	if dir == "" {
		return errors.New("service: state directory path is empty")
	}
	dir = filepath.Clean(dir)
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return fmt.Errorf("service: parse state dir SDDL: %w", err)
	}
	defer runtime.KeepAlive(sd)
	dacl, _, err := sd.DACL()
	if err != nil {
		return fmt.Errorf("service: state dir DACL: %w", err)
	}
	if dacl == nil {
		return errors.New("service: state dir SDDL produced an empty DACL")
	}
	sa := &windows.SecurityAttributes{
		Length:             uint32(unsafe.Sizeof(windows.SecurityAttributes{})), //nolint:gosec // constant struct size
		SecurityDescriptor: sd,
	}
	p, err := windows.UTF16PtrFromString(dir)
	if err != nil {
		return fmt.Errorf("service: state dir path %q: %w", dir, err)
	}
	err = windows.CreateDirectory(p, sa)
	if errors.Is(err, windows.ERROR_PATH_NOT_FOUND) {
		parent := filepath.Dir(dir)
		if parent != dir {
			if mkErr := os.MkdirAll(parent, 0o750); mkErr != nil {
				return fmt.Errorf("service: create parent of %s: %w", dir, mkErr)
			}
			err = windows.CreateDirectory(p, sa)
		}
	}
	if err == nil {
		return nil
	}
	if !errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
		return fmt.Errorf("service: create state dir %s: %w", dir, err)
	}
	attrs, err := windows.GetFileAttributes(p)
	if err != nil {
		return fmt.Errorf("service: stat state dir %s: %w", dir, err)
	}
	if attrs&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return fmt.Errorf("service: state dir %s must not be a symlink or reparse point", dir)
	}
	if attrs&windows.FILE_ATTRIBUTE_DIRECTORY == 0 {
		return fmt.Errorf("service: state dir %s is not a directory", dir)
	}
	if !tightenExisting {
		return nil
	}
	if err := windows.SetNamedSecurityInfo(
		dir,
		windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
		nil,
		nil,
		dacl,
		nil,
	); err != nil {
		return fmt.Errorf("service: restrict ACL on %s: %w", dir, err)
	}
	return nil
}

// IsService reports whether the process was started by the service
// control manager.
func IsService() (bool, error) { return svc.IsWindowsService() }

func mgrRecoveryActions(p RecoveryPolicy) ([]mgr.RecoveryAction, error) {
	if len(p.Actions) == 0 {
		return nil, errors.New("service: recovery policy has no actions")
	}
	actions := make([]mgr.RecoveryAction, len(p.Actions))
	for i, a := range p.Actions {
		switch a.Kind {
		case RecoveryRestart:
			if a.Delay < 0 {
				return nil, fmt.Errorf("service: negative recovery delay %v", a.Delay)
			}
			actions[i] = mgr.RecoveryAction{Type: mgr.ServiceRestart, Delay: a.Delay}
		default:
			return nil, fmt.Errorf("service: unknown recovery action kind %d", a.Kind)
		}
	}
	return actions, nil
}

// Install registers the service: automatic start, restart 5 s after a
// crash or a non-zero exit (three entries, reset daily).
// If configuring recovery fails, the newly created service is deleted so no
// half-configured service without auto-restart is left behind.
func Install(c Config) error {
	policy := DefaultRecoveryPolicy()
	actions, err := mgrRecoveryActions(policy)
	if err != nil {
		return err
	}
	m, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("service: connect to the service manager (administrator rights needed): %w", err)
	}
	defer func() { _ = m.Disconnect() }()
	if s, err := m.OpenService(c.Name); err == nil {
		_ = s.Close()
		return fmt.Errorf("service: %s is already installed (uninstall it first)", c.Name)
	}
	s, err := m.CreateService(c.Name, c.Exe, mgr.Config{
		ServiceType:  windows.SERVICE_WIN32_OWN_PROCESS,
		StartType:    mgr.StartAutomatic,
		ErrorControl: mgr.ErrorNormal,
		DisplayName:  c.DisplayName,
		Description:  c.Description,
	}, c.Args...)
	if err != nil {
		return fmt.Errorf("service: create %s: %w", c.Name, err)
	}
	defer func() { _ = s.Close() }()
	if err := s.SetRecoveryActions(actions, policy.ResetPeriodSeconds); err != nil {
		_ = s.Delete()
		return fmt.Errorf("service: recovery actions: %w", err)
	}
	if err := s.SetRecoveryActionsOnNonCrashFailures(policy.OnNonCrashFailures); err != nil {
		_ = s.Delete()
		return fmt.Errorf("service: recovery on failures: %w", err)
	}
	return nil
}

// Uninstall stops the service if it runs and deletes it. The caller then
// removes whatever a crashed run left (`meshvpn down`).
func Uninstall(name string, timeout time.Duration) error {
	m, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("service: connect to the service manager (administrator rights needed): %w", err)
	}
	defer func() { _ = m.Disconnect() }()
	s, err := m.OpenService(name)
	if err != nil {
		return fmt.Errorf("service: open %s: %w", name, err)
	}
	defer func() { _ = s.Close() }()
	if err := stop(s, timeout); err != nil {
		return err
	}
	if err := s.Delete(); err != nil {
		return fmt.Errorf("service: delete %s: %w", name, err)
	}
	return nil
}

// Start starts the service and waits until it runs or stops.
func Start(name string, timeout time.Duration) error {
	return withService(name, func(s *mgr.Service) error {
		if err := s.Start(); err != nil {
			return fmt.Errorf("service: start %s: %w", name, err)
		}
		st, err := waitState(s, func(st svc.State) bool { return st == svc.Running || st == svc.Stopped }, timeout)
		if err != nil {
			return err
		}
		if st != svc.Running {
			return fmt.Errorf("service: %s stopped right after start (see its log)", name)
		}
		return nil
	})
}

// Stop asks the service to stop (a clean stop: the network is opened) and
// waits for it.
func Stop(name string, timeout time.Duration) error {
	return withService(name, func(s *mgr.Service) error { return stop(s, timeout) })
}

func withService(name string, fn func(*mgr.Service) error) error {
	m, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("service: connect to the service manager (administrator rights needed): %w", err)
	}
	defer func() { _ = m.Disconnect() }()
	s, err := m.OpenService(name)
	if err != nil {
		return fmt.Errorf("service: open %s: %w", name, err)
	}
	defer func() { _ = s.Close() }()
	return fn(s)
}

func stop(s *mgr.Service, timeout time.Duration) error {
	st, err := s.Query()
	if err != nil {
		return fmt.Errorf("service: query %s: %w", s.Name, err)
	}
	if st.State == svc.Stopped {
		return nil
	}
	if _, err := s.Control(svc.Stop); err != nil && !errors.Is(err, windows.ERROR_SERVICE_NOT_ACTIVE) {
		return fmt.Errorf("service: stop %s: %w", s.Name, err)
	}
	_, err = waitState(s, func(st svc.State) bool { return st == svc.Stopped }, timeout)
	return err
}

func waitState(s *mgr.Service, done func(svc.State) bool, timeout time.Duration) (svc.State, error) {
	deadline := time.Now().Add(timeout)
	for {
		st, err := s.Query()
		if err != nil {
			return 0, fmt.Errorf("service: query %s: %w", s.Name, err)
		}
		if done(st.State) {
			return st.State, nil
		}
		if time.Now().After(deadline) {
			return st.State, fmt.Errorf("service: %s still in state %d after %v", s.Name, st.State, timeout)
		}
		time.Sleep(300 * time.Millisecond)
	}
}

// Run serves the service control manager until run returns. run gets a
// channel that is closed when the manager asks the service to stop
// (Stop or system shutdown); run must then stop cleanly and return. A
// non-nil error from run is reported as a service-specific exit code 1,
// which makes the manager apply the recovery actions (restart).
func Run(name string, run func(stop <-chan struct{}) error) error {
	return svc.Run(name, &handler{run: run})
}

type handler struct {
	run func(stop <-chan struct{}) error
}

func (h *handler) Execute(_ []string, req <-chan svc.ChangeRequest, status chan<- svc.Status) (bool, uint32) {
	status <- svc.Status{State: svc.StartPending}
	stopCh := make(chan struct{})
	done := make(chan error, 1)
	go func() { done <- h.run(stopCh) }()
	status <- svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}
	stopping := false
	for {
		select {
		case c := <-req:
			switch c.Cmd {
			case svc.Interrogate:
				status <- c.CurrentStatus
			case svc.Stop, svc.Shutdown:
				if !stopping {
					stopping = true
					status <- svc.Status{State: svc.StopPending, WaitHint: 30000}
					close(stopCh)
				}
			default:
			}
		case err := <-done:
			if err != nil {
				return true, 1
			}
			return false, 0
		}
	}
}

//go:build windows

// Package service runs `meshvpn up` as a Windows service, the counterpart
// of the systemd unit on Linux (client/packaging/systemd): automatic start
// at boot, restart on failure, a clean stop on `meshvpn service stop`, and
// kill-switch preservation across system shutdown/reboot.
//
// Crash semantics follow the kill switch (client/platform/windows/wfp):
// the WFP filters are persistent, so between a crash or reboot and the
// restart by the service manager the host stays closed, and the restarted
// process takes the filters over atomically. An explicit stop removes them.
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
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

// privateFileSDDLBase restricts an individual state file to
// NT AUTHORITY\SYSTEM and BUILTIN\Administrators with a protected DACL.
const privateFileSDDLBase = "D:P(A;;FA;;;SY)(A;;FA;;;BA)"

// EnsureDir creates dir (and any missing parents), verifies that neither dir
// nor its existing ancestors are reparse points, sets owner to SYSTEM (when
// running as SYSTEM) or BUILTIN\Administrators, and applies StateDirSDDL on an
// open handle to avoid TOCTOU races.
//
// Per docs/CLIENT.md §11.5, the service owns its state directory strictly
// (SYSTEM and Administrators only). Existing user ACEs are intentionally not
// preserved, and a non-admin owner is replaced so a user who pre-created the
// directory cannot keep ownership privileges to restore access. Refuses root,
// system, and user-profile directories, and requires leaf name "MeshVPN"
// (case-insensitive) so a user directory's ACL is never replaced.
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

func strictOwnerSID() (*windows.SID, error) {
	tok := windows.GetCurrentProcessToken()
	tu, err := tok.GetTokenUser()
	if err != nil {
		return nil, fmt.Errorf("service: query current token user: %w", err)
	}
	if tu.User.Sid.IsWellKnown(windows.WinLocalSystemSid) {
		return windows.CreateWellKnownSid(windows.WinLocalSystemSid)
	}
	return windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
}

func isStrictOwnerSID(sid *windows.SID) bool {
	if sid == nil {
		return false
	}
	return sid.IsWellKnown(windows.WinLocalSystemSid) || sid.IsWellKnown(windows.WinBuiltinAdministratorsSid)
}

func normalizeWindowsPath(p string) string {
	p = filepath.Clean(p)
	if len(p) > 3 {
		p = strings.TrimRight(p, `\/`)
	}
	return p
}

func isSameOrUnderWindowsPath(path, parent string, includeEqual bool) bool {
	fullPath := normalizeWindowsPath(path)
	fullParent := normalizeWindowsPath(parent)
	if fullPath == "" || fullParent == "" {
		return false
	}
	if strings.EqualFold(fullPath, fullParent) {
		return includeEqual
	}
	prefix := strings.TrimRight(fullParent, `\/`) + `\`
	return len(fullPath) > len(prefix) && strings.EqualFold(fullPath[:len(prefix)], prefix)
}

func validateStrictStateDir(dir string) error {
	if dir == "" {
		return errors.New("service: state directory path is empty")
	}
	if strings.HasPrefix(dir, `\\`) || strings.HasPrefix(dir, `//`) {
		return fmt.Errorf("service: state dir %q must not be a UNC or device path", dir)
	}
	clean := normalizeWindowsPath(dir)
	if strings.HasPrefix(clean, `\\`) {
		return fmt.Errorf("service: state dir %q must not be a UNC or device path", dir)
	}
	if !filepath.IsAbs(clean) {
		return fmt.Errorf("service: state dir %q must be an absolute path", dir)
	}
	if filepath.Dir(clean) == clean {
		return fmt.Errorf("service: state dir %q must not be a drive root", dir)
	}
	if !strings.EqualFold(filepath.Base(clean), "meshvpn") {
		return fmt.Errorf("service: state dir %q must have leaf directory name MeshVPN", dir)
	}
	exactDenied := []string{
		os.Getenv("ProgramData"),
		os.Getenv("ALLUSERSPROFILE"),
	}
	for _, root := range exactDenied {
		if root != "" && strings.EqualFold(clean, normalizeWindowsPath(root)) {
			return fmt.Errorf("service: state dir %q must not be protected directory %q", dir, root)
		}
	}
	subtreeDenied := []string{
		os.Getenv("SystemRoot"),
		os.Getenv("WINDIR"),
		os.Getenv("ProgramFiles"),
		os.Getenv("ProgramFiles(x86)"),
		os.Getenv("ProgramW6432"),
		os.Getenv("USERPROFILE"),
		os.Getenv("PUBLIC"),
		os.Getenv("APPDATA"),
		os.Getenv("LOCALAPPDATA"),
		os.Getenv("OneDrive"),
		os.Getenv("TEMP"),
		os.Getenv("TMP"),
	}
	if sd := os.Getenv("SystemDrive"); sd != "" {
		subtreeDenied = append(subtreeDenied, filepath.Join(strings.TrimRight(sd, `\/`)+`\`, "Users"))
	}
	for _, root := range subtreeDenied {
		if root != "" && isSameOrUnderWindowsPath(clean, root, true) {
			return fmt.Errorf("service: state dir %q must not be inside protected or user directory %q", dir, root)
		}
	}
	return nil
}

func verifyNoReparseAncestors(dir string) error {
	cur := normalizeWindowsPath(dir)
	for cur != "" {
		parent := normalizeWindowsPath(filepath.Dir(cur))
		if parent == cur {
			break
		}
		p, err := windows.UTF16PtrFromString(cur)
		if err != nil {
			return fmt.Errorf("service: ancestor path %q: %w", cur, err)
		}
		h, err := windows.CreateFile(
			p,
			windows.FILE_READ_ATTRIBUTES,
			windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
			nil,
			windows.OPEN_EXISTING,
			windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT,
			0,
		)
		if err != nil {
			if errors.Is(err, windows.ERROR_FILE_NOT_FOUND) || errors.Is(err, windows.ERROR_PATH_NOT_FOUND) {
				cur = parent
				continue
			}
			return fmt.Errorf("service: open ancestor dir %s: %w", cur, err)
		}
		var info windows.ByHandleFileInformation
		infoErr := windows.GetFileInformationByHandle(h, &info)
		_ = windows.CloseHandle(h)
		if infoErr != nil {
			return fmt.Errorf("service: stat ancestor dir %s: %w", cur, infoErr)
		}
		if info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
			return fmt.Errorf("service: ancestor dir %s must not be a symlink or reparse point", cur)
		}
		if info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY == 0 {
			return fmt.Errorf("service: ancestor path %s is not a directory", cur)
		}
		cur = parent
	}
	return nil
}

func openVerifiedDirHandle(dir string, access uint32) (windows.Handle, error) {
	p, err := windows.UTF16PtrFromString(dir)
	if err != nil {
		return 0, fmt.Errorf("service: state dir path %q: %w", dir, err)
	}
	// Omit FILE_SHARE_DELETE so the directory cannot be renamed or unlinked
	// while we verify and apply security info on the handle.
	h, err := windows.CreateFile(
		p,
		access,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE,
		nil,
		windows.OPEN_EXISTING,
		windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT,
		0,
	)
	if err != nil {
		return 0, fmt.Errorf("service: open state dir %s: %w", dir, err)
	}
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &info); err != nil {
		_ = windows.CloseHandle(h)
		return 0, fmt.Errorf("service: stat state dir %s: %w", dir, err)
	}
	if info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		_ = windows.CloseHandle(h)
		return 0, fmt.Errorf("service: state dir %s must not be a symlink or reparse point", dir)
	}
	if info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY == 0 {
		_ = windows.CloseHandle(h)
		return 0, fmt.Errorf("service: state dir %s is not a directory", dir)
	}
	return h, nil
}

func ensureDirWithSDDL(dir, sddl string, tightenExisting bool) error {
	if dir == "" {
		return errors.New("service: state directory path is empty")
	}
	dir = filepath.Clean(dir)
	var ownerSID *windows.SID
	createSDDL := sddl
	if tightenExisting {
		if err := validateStrictStateDir(dir); err != nil {
			return err
		}
		var err error
		ownerSID, err = strictOwnerSID()
		if err != nil {
			return err
		}
		if ownerSID.IsWellKnown(windows.WinLocalSystemSid) {
			createSDDL = "O:SY" + sddl
		} else {
			createSDDL = "O:BA" + sddl
		}
	}
	sd, err := windows.SecurityDescriptorFromString(createSDDL)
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
	if tightenExisting {
		if err := verifyNoReparseAncestors(filepath.Dir(dir)); err != nil {
			return err
		}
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
			if tightenExisting {
				if vErr := verifyNoReparseAncestors(parent); vErr != nil {
					return vErr
				}
			}
			if mkErr := os.MkdirAll(parent, 0o750); mkErr != nil {
				return fmt.Errorf("service: create parent of %s: %w", dir, mkErr)
			}
			err = windows.CreateDirectory(p, sa)
		}
	}
	if err != nil && !errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
		return fmt.Errorf("service: create state dir %s: %w", dir, err)
	}
	if !tightenExisting {
		if err == nil {
			return nil
		}
		h, openErr := openVerifiedDirHandle(dir, windows.FILE_READ_ATTRIBUTES)
		if openErr != nil {
			return openErr
		}
		_ = windows.CloseHandle(h)
		return nil
	}
	// Open by handle (never following reparse points and blocking delete/rename)
	// and apply owner + protected DACL directly to the verified handle so a
	// pre-existing user-owned directory loses ownership and there is no TOCTOU race.
	h, openErr := openVerifiedDirHandle(dir, windows.READ_CONTROL|windows.WRITE_DAC|windows.WRITE_OWNER)
	if openErr != nil {
		return openErr
	}
	defer func() { _ = windows.CloseHandle(h) }()
	if err := verifyNoReparseAncestors(filepath.Dir(dir)); err != nil {
		return err
	}
	if err := windows.SetSecurityInfo(
		h,
		windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
		ownerSID,
		nil,
		dacl,
		nil,
	); err != nil {
		return fmt.Errorf("service: restrict owner and ACL on %s: %w", dir, err)
	}
	curSD, err := windows.GetSecurityInfo(
		h,
		windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION,
	)
	if err != nil {
		return fmt.Errorf("service: verify owner and ACL on %s: %w", dir, err)
	}
	defer runtime.KeepAlive(curSD)
	curOwner, _, err := curSD.Owner()
	if err != nil {
		return fmt.Errorf("service: read owner of %s: %w", dir, err)
	}
	if !isStrictOwnerSID(curOwner) {
		return fmt.Errorf("service: state dir %s owner %s is not SYSTEM or Administrators", dir, curOwner)
	}
	ctrl, _, err := curSD.Control()
	if err != nil {
		return fmt.Errorf("service: read security descriptor control of %s: %w", dir, err)
	}
	if ctrl&windows.SE_DACL_PROTECTED == 0 {
		return fmt.Errorf("service: state dir %s DACL is not protected", dir)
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

func mgrServiceConfig(c Config) mgr.Config {
	return mgr.Config{
		ServiceType:  windows.SERVICE_WIN32_OWN_PROCESS,
		StartType:    mgr.StartAutomatic,
		ErrorControl: mgr.ErrorNormal,
		Dependencies: []string{BFEDependency},
		DisplayName:  c.DisplayName,
		Description:  c.Description,
	}
}

// ensureBFEDependency checks an already-installed service's Dependencies and
// adds BFEDependency via ChangeServiceConfig when missing, leaving all other
// service settings untouched.
func ensureBFEDependency(s *mgr.Service) (bool, error) {
	return ensureBFEDependencyWith(
		func() ([]string, error) {
			cfg, err := s.Config()
			if err != nil {
				return nil, err
			}
			return cfg.Dependencies, nil
		},
		func(deps []string) error {
			block, err := encodeDependenciesBlock(deps)
			if err != nil {
				return err
			}
			var depsPtr *uint16
			if len(block) > 0 {
				depsPtr = &block[0]
			}
			defer runtime.KeepAlive(block)
			return windows.ChangeServiceConfig(
				s.Handle,
				windows.SERVICE_NO_CHANGE,
				windows.SERVICE_NO_CHANGE,
				windows.SERVICE_NO_CHANGE,
				nil,
				nil,
				nil,
				depsPtr,
				nil,
				nil,
				nil,
			)
		},
	)
}

// Install registers the service: automatic start (after BFE), restart 5 s
// after a crash or a non-zero exit (three entries, reset daily).
// If configuring recovery fails, the newly created service is deleted so no
// half-configured service without auto-restart is left behind.
func Install(c Config) error {
	if err := validateConfig(c); err != nil {
		return err
	}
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
		updated, migErr := ensureBFEDependency(s)
		_ = s.Close()
		if migErr != nil {
			return fmt.Errorf("service: %s is already installed (ensure BFE dependency: %w)", c.Name, migErr)
		}
		if updated {
			return fmt.Errorf("service: %s is already installed (added BFE dependency; uninstall it first to reinstall)", c.Name)
		}
		return fmt.Errorf("service: %s is already installed (uninstall it first)", c.Name)
	}
	s, err := m.CreateService(c.Name, c.Exe, mgrServiceConfig(c), c.Args...)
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

// Start ensures the BFE dependency is present on already-installed services,
// then starts the service and waits until it runs or stops.
func Start(name string, timeout time.Duration) error {
	return withService(name, func(s *mgr.Service) error {
		if _, err := ensureBFEDependency(s); err != nil {
			return fmt.Errorf("service: ensure BFE dependency for %s: %w", name, err)
		}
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
	return RunWithReason(name, func(stop <-chan StopReason) error {
		ch := make(chan struct{})
		done := make(chan struct{})
		defer close(done)
		go func() {
			select {
			case <-stop:
				close(ch)
			case <-done:
			}
		}()
		return run(ch)
	})
}

// RunWithReason serves the service control manager until run returns,
// delivering StopUser on explicit Stop and StopShutdown on OS shutdown/reboot
// before closing stop.
func RunWithReason(name string, run func(stop <-chan StopReason) error) error {
	return svc.Run(name, &handler{run: run})
}

type handler struct {
	run func(stop <-chan StopReason) error
}

func (h *handler) Execute(_ []string, req <-chan svc.ChangeRequest, status chan<- svc.Status) (bool, uint32) {
	status <- svc.Status{State: svc.StartPending}
	stopCh := make(chan StopReason, 1)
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
			case svc.Stop:
				if !stopping {
					stopping = true
					status <- svc.Status{State: svc.StopPending, WaitHint: 30000}
					stopCh <- StopUser
					close(stopCh)
				}
			case svc.Shutdown:
				if !stopping {
					stopping = true
					status <- svc.Status{State: svc.StopPending, WaitHint: 30000}
					stopCh <- StopShutdown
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

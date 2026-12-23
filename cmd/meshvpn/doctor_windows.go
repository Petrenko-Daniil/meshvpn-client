//go:build windows

package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"

	"meshvpn.local/client/enroll"
	"meshvpn.local/client/platform/windows/service"
)

func checkStateDirPerms(stateDir string) doctorCheck {
	p, err := windows.UTF16PtrFromString(stateDir)
	if err != nil {
		return doctorCheck{
			Name:   "state_dir_perms",
			Status: doctorFail,
			Detail: "invalid state directory path",
			Hint:   "pass a valid directory path to --state-dir",
		}
	}
	attrs, err := windows.GetFileAttributes(p)
	if err != nil {
		if errors.Is(err, windows.ERROR_FILE_NOT_FOUND) || errors.Is(err, windows.ERROR_PATH_NOT_FOUND) {
			return doctorCheck{
				Name:   "state_dir_perms",
				Status: doctorWarn,
				Detail: "state directory does not exist",
				Hint:   "run 'meshvpn keygen' or 'meshvpn enroll <invite>' to create it",
			}
		}
		return doctorCheck{
			Name:   "state_dir_perms",
			Status: doctorFail,
			Detail: "cannot inspect state directory: " + err.Error(),
			Hint:   "run as Administrator or pass a readable --state-dir",
		}
	}
	if attrs&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return doctorCheck{
			Name:   "state_dir_perms",
			Status: doctorFail,
			Detail: "state directory must not be a symlink or reparse point",
			Hint:   "replace the link with a real directory",
		}
	}
	if attrs&windows.FILE_ATTRIBUTE_DIRECTORY == 0 {
		return doctorCheck{
			Name:   "state_dir_perms",
			Status: doctorFail,
			Detail: "state directory path is not a directory",
			Hint:   "pass a directory path to --state-dir",
		}
	}
	var issues []string
	if msg := inspectWindowsDACL(stateDir); msg != "" {
		issues = append(issues, "state directory: "+msg)
	}
	checked := 0
	for _, name := range []string{enroll.KeyFileName, enroll.StateFileName, enroll.BundleFileName} {
		fp := filepath.Join(stateDir, name)
		if _, ferr := os.Stat(fp); ferr != nil {
			if errors.Is(ferr, os.ErrNotExist) {
				continue
			}
			issues = append(issues, fmt.Sprintf("%s unreadable: %s", name, ferr.Error()))
			continue
		}
		checked++
		if msg := inspectWindowsDACL(fp); msg != "" {
			issues = append(issues, name+": "+msg)
		}
	}
	if len(issues) > 0 {
		return doctorCheck{
			Name:   "state_dir_perms",
			Status: doctorFail,
			Detail: strings.Join(issues, "; "),
			Hint:   "reinstall or run 'meshvpn service install' as Administrator to tighten ACLs",
		}
	}
	return doctorCheck{
		Name:   "state_dir_perms",
		Status: doctorOK,
		Detail: fmt.Sprintf("protected DACL without broad ACEs, checked %d state file(s)", checked),
	}
}

func inspectWindowsDACL(path string) string {
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return "cannot read DACL: " + err.Error()
	}
	if sd == nil {
		return "empty security descriptor"
	}
	defer runtime.KeepAlive(sd)
	ctrl, _, err := sd.Control()
	if err != nil {
		return "cannot read security descriptor control: " + err.Error()
	}
	if ctrl&windows.SE_DACL_PROTECTED == 0 {
		return "DACL is not protected"
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return "cannot read DACL: " + err.Error()
	}
	if dacl == nil || dacl.AceCount == 0 {
		return "DACL is empty"
	}
	for i := uint16(0); i < dacl.AceCount; i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, uint32(i), &ace); err != nil {
			return "cannot read ACE: " + err.Error()
		}
		if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE {
			continue
		}
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart)) //nolint:gosec // Win32 ACCESS_ALLOWED_ACE trailing SID
		switch sid.String() {
		case "S-1-1-0", "S-1-5-11", "S-1-5-32-545":
			return "DACL grants access to broad group " + sid.String()
		}
	}
	return ""
}

func checkTUNAndPrivileges() doctorCheck {
	elevated := windows.GetCurrentProcessToken().IsElevated()
	wintunFound := false
	if exe, err := os.Executable(); err == nil {
		if _, err := os.Stat(filepath.Join(filepath.Dir(exe), "wintun.dll")); err == nil {
			wintunFound = true
		}
	}
	if !wintunFound {
		if _, err := exec.LookPath("wintun.dll"); err == nil {
			wintunFound = true
		}
	}
	if elevated && wintunFound {
		return doctorCheck{
			Name:   "tun_privileges",
			Status: doctorOK,
			Detail: "elevated, wintun.dll found",
		}
	}
	var details, hints []string
	if !elevated {
		details = append(details, "not running as Administrator")
		hints = append(hints, "run from an Administrator prompt or use the MeshVPN Windows service")
	}
	if !wintunFound {
		details = append(details, "wintun.dll not found")
		hints = append(hints, "place wintun.dll next to meshvpn.exe or reinstall the MeshVPN package")
	}
	return doctorCheck{
		Name:   "tun_privileges",
		Status: doctorFail,
		Detail: strings.Join(details, "; "),
		Hint:   strings.Join(hints, "; "),
	}
}

func checkPlatformTooling() doctorCheck {
	scm, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		return doctorCheck{
			Name:   "windows_service",
			Status: doctorWarn,
			Detail: "cannot connect to Service Control Manager: " + err.Error(),
			Hint:   "re-run 'meshvpn doctor' as Administrator to inspect the MeshVPN service",
		}
	}
	defer func() { _ = windows.CloseServiceHandle(scm) }()

	namePtr, err := windows.UTF16PtrFromString(service.DefaultName)
	if err != nil {
		return doctorCheck{
			Name:   "windows_service",
			Status: doctorFail,
			Detail: "invalid service name",
		}
	}
	h, err := windows.OpenService(scm, namePtr, windows.SERVICE_QUERY_STATUS)
	if err != nil {
		if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
			return doctorCheck{
				Name:   "windows_service",
				Status: doctorFail,
				Detail: "MeshVPN service is not installed",
				Hint:   "run 'meshvpn service install' as Administrator or use the Windows installer",
			}
		}
		if errors.Is(err, windows.ERROR_ACCESS_DENIED) {
			return doctorCheck{
				Name:   "windows_service",
				Status: doctorWarn,
				Detail: "cannot query MeshVPN service (access denied)",
				Hint:   "re-run 'meshvpn doctor' as Administrator to inspect the MeshVPN service",
			}
		}
		return doctorCheck{
			Name:   "windows_service",
			Status: doctorFail,
			Detail: "cannot query MeshVPN service: " + err.Error(),
			Hint:   "check the Windows Service Control Manager (services.msc)",
		}
	}
	defer func() { _ = windows.CloseServiceHandle(h) }()

	var st windows.SERVICE_STATUS
	if err := windows.QueryServiceStatus(h, &st); err != nil {
		return doctorCheck{
			Name:   "windows_service",
			Status: doctorWarn,
			Detail: "MeshVPN service installed, but status query failed: " + err.Error(),
			Hint:   "re-run 'meshvpn doctor' as Administrator to inspect the service state",
		}
	}
	switch st.CurrentState {
	case windows.SERVICE_RUNNING:
		return doctorCheck{
			Name:   "windows_service",
			Status: doctorOK,
			Detail: "MeshVPN service installed (state=running)",
		}
	case windows.SERVICE_STOPPED:
		return doctorCheck{
			Name:   "windows_service",
			Status: doctorWarn,
			Detail: "MeshVPN service installed (state=stopped)",
			Hint:   "start it with 'meshvpn service start' as Administrator",
		}
	default:
		return doctorCheck{
			Name:   "windows_service",
			Status: doctorOK,
			Detail: fmt.Sprintf("MeshVPN service installed (state=%d)", st.CurrentState),
		}
	}
}

func checkVPNConflict(context.Context, bool) doctorCheck {
	return doctorCheck{
		Name:   "vpn_conflict",
		Status: doctorSkip,
		Detail: "VPN/proxy route conflict check is not yet implemented on Windows",
	}
}

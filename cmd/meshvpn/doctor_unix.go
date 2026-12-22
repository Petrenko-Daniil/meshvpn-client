//go:build !windows

package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"meshvpn.local/client/enroll"
)

func checkStateDirPerms(stateDir string) doctorCheck {
	info, err := os.Lstat(stateDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return doctorCheck{
				Name:   "state_dir_perms",
				Status: doctorWarn,
				Detail: "state directory does not exist",
				Hint:   "run 'meshvpn keygen' or 'meshvpn enroll <invite>' to create it with mode 0700",
			}
		}
		return doctorCheck{
			Name:   "state_dir_perms",
			Status: doctorFail,
			Detail: "cannot inspect state directory: " + err.Error(),
			Hint:   "run with the user that owns the state directory or pass --state-dir",
		}
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return doctorCheck{
			Name:   "state_dir_perms",
			Status: doctorFail,
			Detail: "state directory must not be a symlink",
			Hint:   "replace the symlink with a real directory owned by the client user (mode 0700)",
		}
	}
	if !info.IsDir() {
		return doctorCheck{
			Name:   "state_dir_perms",
			Status: doctorFail,
			Detail: "state directory path is not a directory",
			Hint:   "pass a directory path to --state-dir",
		}
	}
	var issues []string
	dirPerm := info.Mode().Perm()
	if dirPerm&0o077 != 0 {
		issues = append(issues, fmt.Sprintf("state directory mode %04o is too permissive (expected 0700)", dirPerm))
	}

	checkedFiles := 0
	for _, name := range []string{enroll.KeyFileName, enroll.StateFileName, enroll.BundleFileName} {
		p := filepath.Join(stateDir, name)
		fi, ferr := os.Lstat(p)
		if ferr != nil {
			if errors.Is(ferr, os.ErrNotExist) {
				continue
			}
			issues = append(issues, fmt.Sprintf("%s unreadable: %s", name, ferr.Error()))
			continue
		}
		checkedFiles++
		if fi.Mode()&os.ModeSymlink != 0 {
			issues = append(issues, name+" must not be a symlink")
			continue
		}
		if fperm := fi.Mode().Perm(); fperm&0o077 != 0 {
			issues = append(issues, fmt.Sprintf("%s mode %04o is too permissive (expected 0600)", name, fperm))
		}
	}
	if len(issues) > 0 {
		return doctorCheck{
			Name:   "state_dir_perms",
			Status: doctorFail,
			Detail: strings.Join(issues, "; "),
			Hint:   "tighten permissions: chmod 0700 on the state directory and chmod 0600 on state files",
		}
	}
	return doctorCheck{
		Name:   "state_dir_perms",
		Status: doctorOK,
		Detail: fmt.Sprintf("dir mode %04o, checked %d state file(s) (mode <= 0600)", dirPerm, checkedFiles),
	}
}

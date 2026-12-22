//go:build windows

package localapi

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"strings"

	"golang.org/x/sys/windows"
)

// operatorFileSDDL matches the service state directory: SYSTEM and
// Administrators only, nothing inherited.
const operatorFileSDDL = "O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)"

// CurrentUserSID returns the SID of the user running this process.
func CurrentUserSID() (string, error) {
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return "", fmt.Errorf("localapi: current user: %w", err)
	}
	return user.User.Sid.String(), nil
}

// WriteOperatorSID records sid in path, readable and writable by SYSTEM and
// Administrators only. Needs an elevated process.
func WriteOperatorSID(path, sid string) error {
	if err := ValidateOperatorSID(sid); err != nil {
		return err
	}
	// Replace rather than overwrite, so that an existing file or link and its
	// permissions are not reused.
	if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("localapi: remove old operator record: %w", err)
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600) //nolint:gosec // fixed name in the data dir
	if err != nil {
		return fmt.Errorf("localapi: create operator record: %w", err)
	}
	_, werr := f.WriteString(sid + "\n")
	if err := errors.Join(werr, f.Close()); err != nil {
		return fmt.Errorf("localapi: write operator record: %w", err)
	}
	sd, err := windows.SecurityDescriptorFromString(operatorFileSDDL)
	if err != nil {
		return err
	}
	owner, _, err := sd.Owner()
	if err != nil {
		return err
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return err
	}
	if err := windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
		owner, nil, dacl, nil); err != nil {
		return fmt.Errorf("localapi: protect operator record: %w", err)
	}
	return nil
}

// ReadOperatorSID returns the recorded operator, or "" if none is recorded. A
// record not owned by SYSTEM or Administrators is refused: any local user can
// create directories under %ProgramData% before the service tightens them.
func ReadOperatorSID(path string) (string, error) {
	st, err := os.Lstat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("localapi: operator record: %w", err)
	}
	if !st.Mode().IsRegular() || st.Size() > 256 {
		return "", errors.New("localapi: operator record is not a small regular file")
	}
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		return "", fmt.Errorf("localapi: operator record owner: %w", err)
	}
	owner, _, err := sd.Owner()
	if err != nil {
		return "", fmt.Errorf("localapi: operator record owner: %w", err)
	}
	if o := owner.String(); o != sidSystem && o != sidAdministrators {
		return "", errors.New("localapi: operator record is not owned by SYSTEM or Administrators")
	}
	data, err := os.ReadFile(path) //nolint:gosec // fixed name in the data dir, owner checked
	if err != nil {
		return "", fmt.Errorf("localapi: read operator record: %w", err)
	}
	sid := strings.TrimSpace(string(data))
	if err := ValidateOperatorSID(sid); err != nil {
		return "", err
	}
	return sid, nil
}

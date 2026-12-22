//go:build windows

package session

import (
	"fmt"
	"runtime"
	"strings"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

func assertPrivateDir(t *testing.T, path string) {
	t.Helper()
	assertRestrictedDACL(t, path)
}

func assertPrivateFile(t *testing.T, path string) {
	t.Helper()
	assertRestrictedDACL(t, path)
}

func snapshotDirACL(t *testing.T, path string) string {
	t.Helper()
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatalf("GetNamedSecurityInfo(%s): %v", path, err)
	}
	if sd == nil {
		return "<nil>"
	}
	defer runtime.KeepAlive(sd)
	ctrl, _, err := sd.Control()
	if err != nil {
		t.Fatalf("security descriptor Control(%s): %v", path, err)
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		t.Fatalf("DACL(%s): %v", path, err)
	}
	if dacl == nil {
		return fmt.Sprintf("ctrl=%#x dacl=<nil>", ctrl)
	}
	var b strings.Builder
	fmt.Fprintf(&b, "ctrl=%#x", ctrl)
	for i := uint16(0); i < dacl.AceCount; i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, uint32(i), &ace); err != nil {
			t.Fatalf("GetAce(%s, %d): %v", path, i, err)
		}
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart)) //nolint:gosec // Win32 ACCESS_ALLOWED_ACE trailing SID
		fmt.Fprintf(&b, "|t=%d,f=%#x,m=%#x,s=%s", ace.Header.AceType, ace.Header.AceFlags, ace.Mask, sid.String())
	}
	return b.String()
}

func assertRestrictedDACL(t *testing.T, path string) {
	t.Helper()
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatalf("GetNamedSecurityInfo(%s): %v", path, err)
	}
	if sd == nil {
		t.Fatalf("%s has nil security descriptor", path)
	}
	defer runtime.KeepAlive(sd)
	ctrl, _, err := sd.Control()
	if err != nil {
		t.Fatalf("security descriptor Control(%s): %v", path, err)
	}
	if ctrl&windows.SE_DACL_PROTECTED == 0 {
		t.Fatalf("%s DACL is not protected (control=%#x)", path, ctrl)
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		t.Fatalf("DACL(%s): %v", path, err)
	}
	if dacl == nil || dacl.AceCount == 0 {
		t.Fatalf("%s has nil or empty DACL", path)
	}
	allowed := allowedPrivateSIDs(t)
	for i := uint16(0); i < dacl.AceCount; i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, uint32(i), &ace); err != nil {
			t.Fatalf("GetAce(%s, %d): %v", path, i, err)
		}
		if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE {
			t.Fatalf("%s ACE[%d] type = %d, want ACCESS_ALLOWED_ACE_TYPE", path, i, ace.Header.AceType)
		}
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart)) //nolint:gosec // Win32 ACCESS_ALLOWED_ACE trailing SID
		sidStr := sid.String()
		if !allowed[sidStr] {
			t.Fatalf("%s ACE[%d] grants access to unexpected SID %s", path, i, sidStr)
		}
	}
}

func allowedPrivateSIDs(t *testing.T) map[string]bool {
	t.Helper()
	allowed := map[string]bool{
		"S-1-5-18":     true, // NT AUTHORITY\SYSTEM
		"S-1-5-32-544": true, // BUILTIN\Administrators
	}
	tok := windows.GetCurrentProcessToken()
	tu, err := tok.GetTokenUser()
	if err != nil {
		t.Fatalf("GetTokenUser: %v", err)
	}
	if tu.User.Sid.IsWellKnown(windows.WinLocalSystemSid) {
		return allowed
	}
	groups, err := tok.GetTokenGroups()
	if err != nil {
		t.Fatalf("GetTokenGroups: %v", err)
	}
	for _, g := range groups.AllGroups() {
		if g.Sid != nil && g.Sid.IsWellKnown(windows.WinBuiltinAdministratorsSid) && g.Attributes&windows.SE_GROUP_ENABLED != 0 {
			return allowed
		}
	}
	allowed[tu.User.Sid.String()] = true
	return allowed
}

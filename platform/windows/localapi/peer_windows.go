//go:build windows

package localapi

import (
	"errors"
	"fmt"
	"runtime"
	"unsafe"

	"golang.org/x/sys/windows"
)

var procImpersonateNamedPipeClient = windows.NewLazySystemDLL("advapi32.dll").NewProc("ImpersonateNamedPipeClient")

// clientToken reads the identity of the client connected to pipe.
func clientToken(pipe windows.Handle) (TokenInfo, error) {
	token, err := impersonationToken(pipe)
	if err != nil {
		return TokenInfo{}, err
	}
	defer func() { _ = token.Close() }()
	return readToken(token)
}

// impersonationToken impersonates the pipe client only long enough to open its
// token. It does so on a goroutine of its own: if reverting fails, the
// goroutine ends while still locked and the runtime destroys the thread, so no
// other code ever runs under the client's identity.
func impersonationToken(pipe windows.Handle) (windows.Token, error) {
	type result struct {
		token windows.Token
		err   error
	}
	ch := make(chan result, 1)
	go func() {
		runtime.LockOSThread()
		if err := procImpersonateNamedPipeClient.Find(); err != nil {
			runtime.UnlockOSThread()
			ch <- result{err: err}
			return
		}
		ok, _, callErr := procImpersonateNamedPipeClient.Call(uintptr(pipe))
		if ok == 0 {
			runtime.UnlockOSThread()
			ch <- result{err: fmt.Errorf("localapi: impersonate client: %w", callErr)}
			return
		}
		var res result
		res.err = windows.OpenThreadToken(windows.CurrentThread(), windows.TOKEN_QUERY, true, &res.token)
		if rerr := windows.RevertToSelf(); rerr != nil {
			if res.err == nil {
				_ = res.token.Close()
			}
			ch <- result{err: fmt.Errorf("localapi: revert to self: %w", rerr)}
			return
		}
		runtime.UnlockOSThread()
		ch <- res
	}()
	res := <-ch
	return res.token, res.err
}

func readToken(token windows.Token) (TokenInfo, error) {
	user, err := token.GetTokenUser()
	if err != nil {
		return TokenInfo{}, fmt.Errorf("localapi: token user: %w", err)
	}
	info := TokenInfo{UserSID: user.User.Sid.String()}
	groups, err := token.GetTokenGroups()
	if err != nil {
		return TokenInfo{}, fmt.Errorf("localapi: token groups: %w", err)
	}
	for _, g := range groups.AllGroups() {
		info.Groups = append(info.Groups, Group{SID: g.Sid.String(), Attributes: g.Attributes})
	}
	info.Integrity, err = integrityLevel(token)
	if err != nil {
		return TokenInfo{}, err
	}
	return info, nil
}

func integrityLevel(token windows.Token) (uint32, error) {
	var n uint32
	err := windows.GetTokenInformation(token, windows.TokenIntegrityLevel, nil, 0, &n)
	if !errors.Is(err, windows.ERROR_INSUFFICIENT_BUFFER) || n < uint32(unsafe.Sizeof(windows.Tokenmandatorylabel{})) {
		return 0, fmt.Errorf("localapi: token integrity size: %w", err)
	}
	buf := make([]byte, n)
	if err := windows.GetTokenInformation(token, windows.TokenIntegrityLevel, &buf[0], n, &n); err != nil {
		return 0, fmt.Errorf("localapi: token integrity: %w", err)
	}
	label := (*windows.Tokenmandatorylabel)(unsafe.Pointer(&buf[0])) //nolint:gosec // size checked above, layout from x/sys
	sid := label.Label.Sid
	if sid == nil || sid.SubAuthorityCount() == 0 {
		return 0, errors.New("localapi: token has no integrity level")
	}
	level := sid.SubAuthority(uint32(sid.SubAuthorityCount()) - 1)
	runtime.KeepAlive(buf)
	return level, nil
}

//go:build linux

package localapi

import (
	"errors"
	"fmt"
	"math"
	"net"
	"os/user"
	"strconv"

	"golang.org/x/sys/unix"
)

// Cred holds the kernel-authenticated peer identity returned by SO_PEERCRED.
// PID is audit-only; /proc/<pid>/exe must not be used for authorization
// (ADR-0039 §4.1).
type Cred struct {
	PID int32
	UID uint32
	GID uint32
}

// PeerCred queries SO_PEERCRED on conn and fails closed if conn is not a Unix
// domain socket, if getsockopt fails, or if the kernel reports invalid sentinel
// UID/GID values.
func PeerCred(conn net.Conn) (Cred, error) {
	uc, ok := conn.(*net.UnixConn)
	if !ok {
		return Cred{}, errors.New("localapi: connection is not a Unix domain socket")
	}
	raw, err := uc.SyscallConn()
	if err != nil {
		return Cred{}, fmt.Errorf("localapi: syscall conn: %w", err)
	}
	var (
		ucred   *unix.Ucred
		sockErr error
	)
	err = raw.Control(func(fd uintptr) {
		if fd > math.MaxInt {
			sockErr = errors.New("invalid socket descriptor")
			return
		}
		ucred, sockErr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
	})
	if err != nil {
		return Cred{}, fmt.Errorf("localapi: control: %w", err)
	}
	if sockErr != nil {
		return Cred{}, fmt.Errorf("localapi: SO_PEERCRED: %w", sockErr)
	}
	if ucred == nil {
		return Cred{}, errors.New("localapi: SO_PEERCRED returned nil")
	}
	if ucred.Uid == math.MaxUint32 || ucred.Gid == math.MaxUint32 {
		return Cred{}, errors.New("localapi: SO_PEERCRED returned invalid uid/gid")
	}
	return Cred{
		PID: ucred.Pid,
		UID: ucred.Uid,
		GID: ucred.Gid,
	}, nil
}

// LookupUserGroups resolves the supplementary group IDs for uid from the OS
// user database. Returns an error on lookup failure (callers must fail closed).
func LookupUserGroups(uid uint32) ([]uint32, error) {
	if uid == math.MaxUint32 {
		return nil, errors.New("localapi: invalid uid")
	}
	u, err := user.LookupId(strconv.FormatUint(uint64(uid), 10))
	if err != nil {
		return nil, fmt.Errorf("localapi: lookup uid %d: %w", uid, err)
	}
	names, err := u.GroupIds()
	if err != nil {
		return nil, fmt.Errorf("localapi: lookup groups for uid %d: %w", uid, err)
	}
	out := make([]uint32, 0, len(names))
	for _, s := range names {
		v, err := strconv.ParseUint(s, 10, 32)
		if err != nil || v == math.MaxUint32 {
			continue
		}
		out = append(out, uint32(v))
	}
	return out, nil
}

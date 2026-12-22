//go:build linux

// Package localapi implements the Linux Unix domain socket transport and
// SO_PEERCRED peer authentication helper for the local agent IPC API
// (ADR-0039 §3.1, §4.1, §12 D1).
package localapi

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	spec "meshvpn.local/spec/localapi"
)

const (
	// DefaultGroup is the authorized IPC group on Linux (ADR-0039 §12 D1).
	DefaultGroup = "meshvpn"
	// DefaultDirMode is the mode for the socket parent directory (ADR-0039 §3.1).
	DefaultDirMode os.FileMode = 0o750
	// DefaultSocketMode is the mode for the Unix domain socket (ADR-0039 §3.1).
	DefaultSocketMode os.FileMode = 0o660

	// maxUnixPathBytes is the safe upper bound for sun_path on Linux (108 bytes incl. NUL).
	maxUnixPathBytes = 108
	probeTimeout     = 200 * time.Millisecond
)

// Config configures a Linux Unix domain socket IPC listener.
type Config struct {
	// Path is the absolute filesystem path for the Unix domain socket.
	Path string
	// Group is the authorized group name (e.g. "meshvpn"). When GroupID is
	// nil and Group is non-empty, Group is resolved via OS group lookup.
	Group string
	// GroupID overrides Group lookup when non-nil.
	GroupID *uint32
	// DirMode is the parent directory mode (must not be group/world writable).
	DirMode os.FileMode
	// SocketMode is the socket file mode (must not grant world access).
	SocketMode os.FileMode
	// RequireRootOwner requires running as euid 0 and owning both parent
	// directory and socket as uid 0 (ADR-0039 §3.1). Set false only in tests.
	RequireRootOwner bool
}

// DefaultConfig returns the strict production defaults from ADR-0039 §3.1 and §12 D1.
func DefaultConfig() Config {
	return Config{
		Path:             spec.DefaultLinuxSocketPath,
		Group:            DefaultGroup,
		DirMode:          DefaultDirMode,
		SocketMode:       DefaultSocketMode,
		RequireRootOwner: true,
	}
}

// Listener wraps a hardened Unix domain stream socket listener.
type Listener struct {
	ln        *net.UnixListener
	dirFD     int
	base      string
	path      string
	dev       uint64
	ino       uint64
	groupID   uint32
	hasGroup  bool
	closeOnce sync.Once
	closeErr  error
}

// Listen prepares the parent directory, safely cleans up any stale socket
// (refusing symlinks and non-socket files), binds the Unix domain socket with
// an owner-only mode, applies ownership and permissions, and returns a ready
// Listener.
func Listen(cfg Config) (*Listener, error) {
	if cfg.Path == "" {
		return nil, errors.New("localapi: socket path is empty")
	}
	sockPath := filepath.Clean(cfg.Path)
	if !filepath.IsAbs(sockPath) {
		return nil, fmt.Errorf("localapi: socket path %q must be absolute", cfg.Path)
	}
	if len(sockPath) >= maxUnixPathBytes {
		return nil, fmt.Errorf("localapi: socket path exceeds %d bytes", maxUnixPathBytes-1)
	}
	dirMode := cfg.DirMode
	if dirMode == 0 {
		dirMode = DefaultDirMode
	}
	if dirMode&0o022 != 0 {
		return nil, fmt.Errorf("localapi: refusing group/world-writable directory mode %#o", dirMode)
	}
	sockMode := cfg.SocketMode
	if sockMode == 0 {
		sockMode = DefaultSocketMode
	}
	if sockMode&0o007 != 0 {
		return nil, fmt.Errorf("localapi: refusing world-accessible socket mode %#o", sockMode)
	}

	euid, err := currentUID()
	if err != nil {
		return nil, err
	}
	if cfg.RequireRootOwner && euid != 0 {
		return nil, errors.New("localapi: root privileges required for root-owned IPC socket")
	}

	gid, hasGID, err := resolveGroup(cfg)
	if err != nil {
		return nil, err
	}
	if cfg.RequireRootOwner && !hasGID {
		return nil, errors.New("localapi: authorized IPC group is required")
	}

	dir := filepath.Dir(sockPath)
	base := filepath.Base(sockPath)
	if base == "." || base == "/" || base == ".." {
		return nil, fmt.Errorf("localapi: invalid socket filename %q", base)
	}

	dirFD, err := openAndHardenDir(dir, dirMode, euid, cfg.RequireRootOwner, gid, hasGID)
	if err != nil {
		return nil, err
	}
	keepDir := false
	defer func() {
		if !keepDir {
			_ = unix.Close(dirFD)
		}
	}()

	if err := prepareSocketPath(dirFD, base, sockPath); err != nil {
		return nil, err
	}

	ln, err := bindRestricted(sockPath)
	if err != nil {
		return nil, err
	}
	ln.SetUnlinkOnClose(false)
	keepLn := false
	defer func() {
		if !keepLn {
			_ = ln.Close()
		}
	}()

	var st unix.Stat_t
	if err := unix.Fstatat(dirFD, base, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return nil, fmt.Errorf("localapi: stat bound socket: %w", err)
	}
	if st.Mode&unix.S_IFMT != unix.S_IFSOCK {
		return nil, errors.New("localapi: bound path is not a socket")
	}
	// Clean up the bound socket if hardening fails below.
	defer func() {
		if !keepLn {
			unlinkIfSameSocket(dirFD, base, st.Dev, st.Ino)
		}
	}()

	if cfg.RequireRootOwner {
		if err := unix.Fchownat(dirFD, base, 0, int(gid), unix.AT_SYMLINK_NOFOLLOW); err != nil {
			return nil, fmt.Errorf("localapi: chown socket: %w", err)
		}
	} else if hasGID {
		if err := unix.Fchownat(dirFD, base, -1, int(gid), unix.AT_SYMLINK_NOFOLLOW); err != nil {
			return nil, fmt.Errorf("localapi: chgrp socket: %w", err)
		}
	}
	if err := os.Chmod(sockPath, sockMode.Perm()); err != nil {
		return nil, fmt.Errorf("localapi: chmod socket: %w", err)
	}

	var finalSt unix.Stat_t
	if err := unix.Fstatat(dirFD, base, &finalSt, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return nil, fmt.Errorf("localapi: verify socket: %w", err)
	}
	if finalSt.Mode&unix.S_IFMT != unix.S_IFSOCK || finalSt.Dev != st.Dev || finalSt.Ino != st.Ino {
		return nil, errors.New("localapi: socket path changed during setup")
	}
	if finalSt.Mode&0o007 != 0 {
		return nil, errors.New("localapi: socket ended up world-accessible")
	}

	keepDir = true
	keepLn = true
	return &Listener{
		ln:       ln,
		dirFD:    dirFD,
		base:     base,
		path:     sockPath,
		dev:      finalSt.Dev,
		ino:      finalSt.Ino,
		groupID:  gid,
		hasGroup: hasGID,
	}, nil
}

// bindRestricted binds and listens on path so that the socket file is never
// accessible beyond its owner until the caller widens its mode. Linux takes the
// mode of a bound socket file from the socket's own inode (minus the umask), so
// it is set on the descriptor before bind. The process umask is deliberately
// left alone: it is shared by all threads, and changing it would corrupt the
// mode of files created concurrently elsewhere in the agent.
func bindRestricted(path string) (*net.UnixListener, error) {
	lc := net.ListenConfig{
		Control: func(_, _ string, c syscall.RawConn) error {
			var chmodErr error
			if err := c.Control(func(fd uintptr) {
				if fd > math.MaxInt {
					chmodErr = errors.New("invalid socket descriptor")
					return
				}
				chmodErr = unix.Fchmod(int(fd), 0o600)
			}); err != nil {
				return err
			}
			return chmodErr
		},
	}
	l, err := lc.Listen(context.Background(), "unix", path)
	if err != nil {
		return nil, fmt.Errorf("localapi: listen unix: %w", err)
	}
	ul, ok := l.(*net.UnixListener)
	if !ok {
		_ = l.Close()
		return nil, errors.New("localapi: listener is not a Unix listener")
	}
	return ul, nil
}

// Accept implements net.Listener.
func (l *Listener) Accept() (net.Conn, error) {
	return l.ln.Accept()
}

// Addr implements net.Listener.
func (l *Listener) Addr() net.Addr {
	return l.ln.Addr()
}

// GroupID reports the resolved authorized IPC group ID, if any.
func (l *Listener) GroupID() (uint32, bool) {
	return l.groupID, l.hasGroup
}

// Path returns the bound socket path.
func (l *Listener) Path() string {
	return l.path
}

// Close closes the listener and unlinks the socket only if it still refers to
// the same socket inode created by Listen.
func (l *Listener) Close() error {
	l.closeOnce.Do(func() {
		err := l.ln.Close()
		unlinkIfSameSocket(l.dirFD, l.base, l.dev, l.ino)
		closeErr := unix.Close(l.dirFD)
		l.closeErr = errors.Join(err, closeErr)
	})
	return l.closeErr
}

func openAndHardenDir(dir string, mode os.FileMode, euid uint32, requireRoot bool, gid uint32, hasGID bool) (int, error) {
	fd, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if errors.Is(err, unix.ENOENT) {
		if mkErr := os.Mkdir(dir, mode.Perm()); mkErr != nil && !errors.Is(mkErr, os.ErrExist) {
			return -1, fmt.Errorf("localapi: create socket dir: %w", mkErr)
		}
		fd, err = unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	}
	if err != nil {
		return -1, fmt.Errorf("localapi: open socket dir: %w", err)
	}
	ok := false
	defer func() {
		if !ok {
			_ = unix.Close(fd)
		}
	}()

	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return -1, fmt.Errorf("localapi: stat socket dir: %w", err)
	}
	if st.Mode&unix.S_IFMT != unix.S_IFDIR {
		return -1, errors.New("localapi: socket parent is not a directory")
	}
	if requireRoot {
		if st.Uid != 0 {
			return -1, fmt.Errorf("localapi: socket dir owned by uid %d, want 0", st.Uid)
		}
		if err := unix.Fchown(fd, 0, int(gid)); err != nil {
			return -1, fmt.Errorf("localapi: chown socket dir: %w", err)
		}
	} else {
		if st.Uid != euid {
			return -1, fmt.Errorf("localapi: socket dir owned by uid %d, want %d", st.Uid, euid)
		}
		if hasGID {
			if err := unix.Fchown(fd, -1, int(gid)); err != nil {
				return -1, fmt.Errorf("localapi: chgrp socket dir: %w", err)
			}
		}
	}
	if err := unix.Fchmod(fd, uint32(mode.Perm())); err != nil {
		return -1, fmt.Errorf("localapi: chmod socket dir: %w", err)
	}
	var finalSt unix.Stat_t
	if err := unix.Fstat(fd, &finalSt); err != nil {
		return -1, fmt.Errorf("localapi: verify socket dir: %w", err)
	}
	if finalSt.Mode&0o022 != 0 {
		return -1, errors.New("localapi: socket dir ended up group/world writable")
	}
	ok = true
	return fd, nil
}

func prepareSocketPath(dirFD int, base, fullPath string) error {
	var st unix.Stat_t
	err := unix.Fstatat(dirFD, base, &st, unix.AT_SYMLINK_NOFOLLOW)
	if errors.Is(err, unix.ENOENT) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("localapi: stat existing socket path: %w", err)
	}
	switch st.Mode & unix.S_IFMT {
	case unix.S_IFLNK:
		return errors.New("localapi: refusing symlink at socket path")
	case unix.S_IFSOCK:
		// Probe whether another agent is actively listening before removing.
		c, derr := net.DialTimeout("unix", fullPath, probeTimeout)
		if derr == nil {
			_ = c.Close()
			return errors.New("localapi: socket is already in use")
		}
		if !errors.Is(derr, syscall.ECONNREFUSED) && !errors.Is(derr, syscall.ENOENT) {
			return fmt.Errorf("localapi: probe existing socket: %w", derr)
		}
		if uerr := unix.Unlinkat(dirFD, base, 0); uerr != nil && !errors.Is(uerr, unix.ENOENT) {
			return fmt.Errorf("localapi: remove stale socket: %w", uerr)
		}
		return nil
	default:
		return errors.New("localapi: refusing non-socket file at socket path")
	}
}

func unlinkIfSameSocket(dirFD int, base string, dev, ino uint64) {
	var st unix.Stat_t
	if err := unix.Fstatat(dirFD, base, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return
	}
	if st.Mode&unix.S_IFMT != unix.S_IFSOCK || st.Dev != dev || st.Ino != ino {
		return
	}
	_ = unix.Unlinkat(dirFD, base, 0)
}

func resolveGroup(cfg Config) (uint32, bool, error) {
	if cfg.GroupID != nil {
		if *cfg.GroupID == math.MaxUint32 {
			return 0, false, errors.New("localapi: invalid group id")
		}
		return *cfg.GroupID, true, nil
	}
	if cfg.Group == "" {
		return 0, false, nil
	}
	g, err := user.LookupGroup(cfg.Group)
	if err != nil {
		return 0, false, fmt.Errorf("localapi: lookup group %q: %w", cfg.Group, err)
	}
	v, err := strconv.ParseUint(g.Gid, 10, 32)
	if err != nil || v == math.MaxUint32 {
		return 0, false, fmt.Errorf("localapi: invalid gid %q for group %q", g.Gid, cfg.Group)
	}
	return uint32(v), true, nil
}

func currentUID() (uint32, error) {
	euid := os.Geteuid()
	if euid < 0 || uint64(euid) > math.MaxUint32 {
		return 0, errors.New("localapi: invalid effective uid")
	}
	return uint32(euid), nil
}

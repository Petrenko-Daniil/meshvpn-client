//go:build windows

package localapi

import (
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"runtime"
	"strings"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	agentapi "meshvpn.local/client/localapi"
	spec "meshvpn.local/spec/localapi"
)

const (
	pipePrefix = `\\.\pipe\`
	// Room for one largest agent frame with its length header.
	pipeBufferBytes = spec.MaxAgentFrameBytes + 4
	// maxHandshakes bounds clients that connected but are not yet identified.
	maxHandshakes   = 8
	maxRetryBackoff = time.Second
	// frameHeaderBytes is read before the client is identified.
	frameHeaderBytes = 4
)

// Config configures a named-pipe listener.
type Config struct {
	// Path is the pipe name, \\.\pipe\….
	Path string
	// OperatorSID is the user who may use the API besides SYSTEM and
	// Administrators; empty for nobody else.
	OperatorSID string
	// HandshakeTimeout bounds the wait for a client's first bytes (default:
	// spec.DefaultFrameTimeout).
	HandshakeTimeout time.Duration
	// Logger receives sanitized warnings (optional).
	Logger *slog.Logger
}

// DefaultConfig returns the production endpoint for the given operator.
func DefaultConfig(operatorSID string) Config {
	return Config{Path: spec.DefaultWindowsPipePath, OperatorSID: operatorSID}
}

// Listener is a named-pipe net.Listener that returns only authorized clients.
type Listener struct {
	path     string
	name     *uint16
	sa       windows.SecurityAttributes
	operator string
	timeout  time.Duration
	log      *slog.Logger

	stop     windows.Handle // manual-reset event, signalled by Close
	done     chan struct{}
	accepted chan *Conn
	slots    chan struct{}
	wg       sync.WaitGroup

	mu      sync.Mutex
	pending map[*os.File]struct{}
	closed  bool

	closeOnce sync.Once
}

// Listen claims the pipe name with a first instance and starts accepting. It
// fails when another process already owns the name.
func Listen(cfg Config) (*Listener, error) {
	if !strings.HasPrefix(cfg.Path, pipePrefix) {
		return nil, fmt.Errorf("localapi: pipe path %q is not a local pipe", cfg.Path)
	}
	sddl, err := BuildSDDL(cfg.OperatorSID)
	if err != nil {
		return nil, err
	}
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return nil, fmt.Errorf("localapi: pipe security descriptor: %w", err)
	}
	name, err := windows.UTF16PtrFromString(cfg.Path)
	if err != nil {
		return nil, fmt.Errorf("localapi: pipe path: %w", err)
	}
	timeout := cfg.HandshakeTimeout
	if timeout <= 0 {
		timeout = spec.DefaultFrameTimeout
	}
	log := cfg.Logger
	if log == nil {
		log = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	l := &Listener{
		path:     cfg.Path,
		name:     name,
		operator: cfg.OperatorSID,
		timeout:  timeout,
		log:      log,
		done:     make(chan struct{}),
		accepted: make(chan *Conn),
		slots:    make(chan struct{}, maxHandshakes),
		pending:  make(map[*os.File]struct{}),
	}
	l.sa = windows.SecurityAttributes{
		Length:             uint32(unsafe.Sizeof(l.sa)),
		SecurityDescriptor: sd,
	}
	l.stop, err = windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		return nil, fmt.Errorf("localapi: create event: %w", err)
	}
	first, err := l.newInstance(true)
	if err != nil {
		_ = windows.CloseHandle(l.stop)
		return nil, fmt.Errorf("localapi: create pipe (is the name already taken?): %w", err)
	}
	l.wg.Add(1)
	go l.acceptLoop(first)
	return l, nil
}

func (l *Listener) newInstance(first bool) (windows.Handle, error) {
	return windows.CreateNamedPipe(l.name, openMode(first), pipeMode,
		windows.PIPE_UNLIMITED_INSTANCES, pipeBufferBytes, pipeBufferBytes, 0, &l.sa)
}

// acceptLoop owns the listening instance h. It creates the successor before it
// gives a connected instance away, so that the name never becomes free while
// the listener is open and nobody else can claim it.
func (l *Listener) acceptLoop(h windows.Handle) {
	defer l.wg.Done()
	var backoff time.Duration
	for {
		err := l.connect(h)
		if l.stopped() {
			_ = windows.CloseHandle(h)
			return
		}
		next, nerr := l.newInstance(false)
		for nerr != nil {
			l.log.Warn("localapi: create pipe instance failed; retrying", "err", nerr.Error())
			if !l.pause(&backoff) {
				_ = windows.CloseHandle(h)
				return
			}
			next, nerr = l.newInstance(false)
		}
		if err != nil {
			// Typically the client left before it was accepted.
			_ = windows.CloseHandle(h)
			h = next
			if !l.pause(&backoff) {
				_ = windows.CloseHandle(h)
				return
			}
			continue
		}
		backoff = 0
		select {
		case l.slots <- struct{}{}:
		case <-l.done:
			_ = windows.CloseHandle(h)
			_ = windows.CloseHandle(next)
			return
		}
		l.wg.Add(1)
		go l.handshake(h)
		h = next
	}
}

// connect waits for a client on h or for Close.
func (l *Listener) connect(h windows.Handle) error {
	event, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		return err
	}
	defer func() { _ = windows.CloseHandle(event) }()

	// The kernel writes to ov until the operation ends: it must not move.
	ov := &windows.Overlapped{HEvent: event}
	var pinner runtime.Pinner
	pinner.Pin(ov)
	defer pinner.Unpin()

	err = windows.ConnectNamedPipe(h, ov)
	switch {
	case err == nil, errors.Is(err, windows.ERROR_PIPE_CONNECTED):
		return nil
	case !errors.Is(err, windows.ERROR_IO_PENDING):
		return err
	}
	var n uint32
	got, err := windows.WaitForMultipleObjects([]windows.Handle{event, l.stop}, false, windows.INFINITE)
	if err == nil && got == windows.WAIT_OBJECT_0 {
		return windows.GetOverlappedResult(h, ov, &n, false)
	}
	_ = windows.CancelIoEx(h, ov)
	_ = windows.GetOverlappedResult(h, ov, &n, true)
	if err != nil {
		return err
	}
	return net.ErrClosed
}

// handshake identifies the client of the connected instance h and hands it to
// Accept, or drops it.
func (l *Listener) handshake(h windows.Handle) {
	defer l.wg.Done()
	defer func() { <-l.slots }()

	// h is overlapped, so the file supports deadlines. File.Fd must never be
	// called on it: that detaches the handle from the runtime poller.
	f := os.NewFile(uintptr(h), l.path)
	if f == nil {
		_ = windows.CloseHandle(h)
		return
	}
	if !l.addPending(f) {
		_ = f.Close()
		return
	}
	keep := false
	defer func() {
		l.removePending(f)
		if !keep {
			_ = f.Close()
		}
	}()

	// Windows refuses to impersonate a pipe client until something has been
	// read from the pipe. Read only the frame length header: no request body
	// is read or allocated before the client is authorized (ADR-0039 §4).
	header := make([]byte, frameHeaderBytes)
	if err := f.SetReadDeadline(time.Now().Add(l.timeout)); err != nil {
		l.log.Warn("localapi: pipe deadline unavailable", "err", err.Error())
		return
	}
	if _, err := io.ReadFull(f, header); err != nil {
		return
	}
	pid, info, err := identify(f)
	if err != nil {
		l.log.Warn("localapi: peer authentication failed", "pid", pid, "err", err.Error())
		return
	}
	tier := Classify(info, l.operator)
	if tier == TierDenied {
		l.log.Warn("localapi: unauthorized peer rejected", "pid", pid)
		return
	}
	c := &Conn{
		f:      f,
		prefix: header,
		addr:   pipeAddr(l.path),
		peer:   PeerFor(tier, int32(pid&0x7fffffff)), //nolint:gosec // masked, audit only
	}
	select {
	case l.accepted <- c:
		keep = true
	case <-l.done:
	}
}

// identify reads the client of f. Control keeps the handle open for the
// duration, so a concurrent Close cannot let its value be reused.
func identify(f *os.File) (pid uint32, info TokenInfo, err error) {
	raw, err := f.SyscallConn()
	if err != nil {
		return 0, TokenInfo{}, err
	}
	cerr := raw.Control(func(fd uintptr) {
		h := windows.Handle(fd)
		_ = windows.GetNamedPipeClientProcessId(h, &pid) // audit only
		info, err = clientToken(h)
	})
	if cerr != nil {
		return pid, TokenInfo{}, cerr
	}
	return pid, info, err
}

func (l *Listener) addPending(f *os.File) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		return false
	}
	l.pending[f] = struct{}{}
	return true
}

func (l *Listener) removePending(f *os.File) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.pending, f)
}

func (l *Listener) stopped() bool {
	select {
	case <-l.done:
		return true
	default:
		return false
	}
}

// pause waits with a growing delay; false means the listener closed.
func (l *Listener) pause(backoff *time.Duration) bool {
	*backoff = min(max(2**backoff, 5*time.Millisecond), maxRetryBackoff)
	select {
	case <-l.done:
		return false
	case <-time.After(*backoff):
		return true
	}
}

// Accept implements net.Listener.
func (l *Listener) Accept() (net.Conn, error) {
	if l.stopped() {
		return nil, net.ErrClosed
	}
	select {
	case c := <-l.accepted:
		return c, nil
	case <-l.done:
		return nil, net.ErrClosed
	}
}

// Addr implements net.Listener.
func (l *Listener) Addr() net.Addr { return pipeAddr(l.path) }

// Path returns the pipe name.
func (l *Listener) Path() string { return l.path }

// Close stops accepting and releases the pipe name. Accepted connections stay
// open and are closed by their owner.
func (l *Listener) Close() error {
	var err error
	l.closeOnce.Do(func() {
		l.mu.Lock()
		l.closed = true
		pending := make([]*os.File, 0, len(l.pending))
		for f := range l.pending {
			pending = append(pending, f)
		}
		l.mu.Unlock()
		close(l.done)
		err = windows.SetEvent(l.stop)
		for _, f := range pending {
			_ = f.Close()
		}
		if err != nil {
			// The accept loop cannot be woken: do not wait for it.
			return
		}
		l.wg.Wait()
		err = windows.CloseHandle(l.stop)
	})
	return err
}

// Conn is an authorized named-pipe connection.
type Conn struct {
	f *os.File
	// prefix holds the bytes consumed to identify the client; Read returns
	// them first. Reads are never concurrent with each other.
	prefix []byte
	addr   pipeAddr
	peer   agentapi.Peer
}

// PeerOf returns the identity established when conn was accepted.
func PeerOf(conn net.Conn) (agentapi.Peer, error) {
	c, ok := conn.(*Conn)
	if !ok {
		return agentapi.Peer{}, errors.New("localapi: connection is not an authorized named pipe")
	}
	return c.peer, nil
}

// Read implements net.Conn.
func (c *Conn) Read(p []byte) (int, error) {
	if len(c.prefix) > 0 {
		n := copy(p, c.prefix)
		c.prefix = c.prefix[n:]
		return n, nil
	}
	return c.f.Read(p)
}

// Write implements net.Conn.
func (c *Conn) Write(p []byte) (int, error) { return c.f.Write(p) }

// Close implements net.Conn. Data already written stays readable by the client.
func (c *Conn) Close() error { return c.f.Close() }

// LocalAddr implements net.Conn.
func (c *Conn) LocalAddr() net.Addr { return c.addr }

// RemoteAddr implements net.Conn.
func (c *Conn) RemoteAddr() net.Addr { return c.addr }

// SetDeadline implements net.Conn.
func (c *Conn) SetDeadline(t time.Time) error { return c.f.SetDeadline(t) }

// SetReadDeadline implements net.Conn.
func (c *Conn) SetReadDeadline(t time.Time) error { return c.f.SetReadDeadline(t) }

// SetWriteDeadline implements net.Conn.
func (c *Conn) SetWriteDeadline(t time.Time) error { return c.f.SetWriteDeadline(t) }

type pipeAddr string

func (pipeAddr) Network() string  { return "pipe" }
func (a pipeAddr) String() string { return string(a) }

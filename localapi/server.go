package localapi

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode"
	"unicode/utf8"

	spec "meshvpn.local/spec/localapi"
)

const fallbackCorrelationID = "unknown"

// PeerFunc extracts the kernel-authenticated peer identity from an accepted
// connection. Failing closed on error prevents unauthenticated reads.
type PeerFunc func(net.Conn) (Peer, error)

// StatusFunc returns the current secret-free status snapshot.
type StatusFunc func() spec.StatusReport

const (
	// closeGrace bounds how long Close waits for connection handlers. Close
	// runs ahead of the VPN teardown, so a stuck handler must not delay it.
	closeGrace = 2 * time.Second

	maxAcceptBackoff = time.Second

	// DefaultImportTimeout bounds one `import`, network requests included.
	DefaultImportTimeout = time.Minute
)

// Config configures a local API Server.
type Config struct {
	// Peer returns kernel-authenticated peer credentials for each accepted conn.
	// It is called from the accept loop and must not block.
	Peer PeerFunc
	// Auth evaluates connect and per-command authorization (zero value denies all).
	Auth AuthPolicy
	// Status supplies the snapshot for the `status` command.
	Status StatusFunc
	// Control performs `connect` and `disconnect`; nil answers `unsupported`.
	Control Controller
	// Import performs `import`; nil answers `unsupported`. When set, callers
	// authorized for it may send frames up to spec.MaxBundleRequestBytes.
	Import Importer
	// ImportTimeout bounds one import (default: DefaultImportTimeout).
	ImportTimeout time.Duration
	// MaxConnections bounds concurrent accepted connections (default: spec.DefaultMaxConnections).
	MaxConnections int
	// MaxConnectionsPerUID bounds concurrent connections of one non-root UID,
	// so that one user cannot occupy every slot (default: a quarter of
	// MaxConnections, at least 1).
	MaxConnectionsPerUID int
	// FrameTimeout bounds frame reads and writes (default: spec.DefaultFrameTimeout).
	FrameTimeout time.Duration
	// MaxRequestBytes caps incoming request frame length before allocation.
	// Defaults to spec.DefaultMaxRequestBytes (128 KiB). Larger frames are
	// read only for `import` (see Import), one at a time.
	MaxRequestBytes uint32
	// MaxEventStreams bounds concurrent events subscriptions (default: spec.DefaultMaxEventStream).
	MaxEventStreams int
	// EventQueueSize bounds the queue of each events subscriber (default: spec.DefaultEventQueueSize).
	EventQueueSize int
	// HeartbeatInterval is how often a heartbeat is queued for subscribers that
	// asked for heartbeat events (default: spec.DefaultHeartbeatEvery).
	HeartbeatInterval time.Duration
	// Logger receives sanitized operational warnings (optional).
	Logger *slog.Logger
}

// Server serves the v1 local agent IPC API over a supplied net.Listener.
//
// `status` and `events` are implemented, `connect` and `disconnect` when a
// Controller is configured, and `import` when an Importer is; otherwise they
// return well-formed `unsupported` error
// responses (or `unauthorized` when forbidden by AuthPolicy or ADR-0039 §12 D3). Every outgoing message, including each event
// frame, is checked by spec.AuditAgentMessage before transmission.
type Server struct {
	ln            net.Listener
	peerFn        PeerFunc
	auth          AuthPolicy
	statusFn      StatusFunc
	control       Controller
	importer      Importer
	importTimeout time.Duration
	// largeFrame admits one oversized request frame at a time.
	largeFrame      chan struct{}
	frameTimeout    time.Duration
	maxRequestBytes uint32
	log             *slog.Logger
	sem             chan struct{}
	maxPerUID       int
	maxStreams      int
	queueSize       int
	heartbeat       time.Duration

	ctx    context.Context
	cancel context.CancelFunc

	mu     sync.Mutex
	conns  map[net.Conn]struct{}
	perUID map[uint32]int
	subs   map[*subscriber]struct{}
	closed bool
	wg     sync.WaitGroup
}

// NewServer constructs a Server bound to ln. Call Serve to accept connections
// and Close to stop accepting and close active connections.
func NewServer(ln net.Listener, cfg Config) (*Server, error) {
	if ln == nil {
		return nil, errors.New("localapi: listener is nil")
	}
	if cfg.Peer == nil {
		return nil, errors.New("localapi: peer authenticator is nil")
	}
	if cfg.Status == nil {
		return nil, errors.New("localapi: status provider is nil")
	}
	maxConns := cfg.MaxConnections
	if maxConns <= 0 {
		maxConns = spec.DefaultMaxConnections
	}
	maxPerUID := cfg.MaxConnectionsPerUID
	if maxPerUID <= 0 {
		maxPerUID = max(1, maxConns/4)
	}
	frameTimeout := cfg.FrameTimeout
	if frameTimeout <= 0 {
		frameTimeout = spec.DefaultFrameTimeout
	}
	maxReqBytes := cfg.MaxRequestBytes
	if maxReqBytes == 0 {
		maxReqBytes = spec.DefaultMaxRequestBytes
	}
	if maxReqBytes > spec.MaxBundleRequestBytes {
		maxReqBytes = spec.MaxBundleRequestBytes
	}
	maxStreams := cfg.MaxEventStreams
	if maxStreams <= 0 {
		maxStreams = spec.DefaultMaxEventStream
	}
	queueSize := cfg.EventQueueSize
	if queueSize <= 0 {
		queueSize = spec.DefaultEventQueueSize
	}
	heartbeat := cfg.HeartbeatInterval
	if heartbeat <= 0 {
		heartbeat = spec.DefaultHeartbeatEvery
	}
	importTimeout := cfg.ImportTimeout
	if importTimeout <= 0 {
		importTimeout = DefaultImportTimeout
	}
	log := cfg.Logger
	if log == nil {
		log = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	ctx, cancel := context.WithCancel(context.Background())
	return &Server{
		ln:              ln,
		peerFn:          cfg.Peer,
		auth:            cfg.Auth,
		statusFn:        cfg.Status,
		control:         cfg.Control,
		importer:        cfg.Import,
		importTimeout:   importTimeout,
		largeFrame:      make(chan struct{}, 1),
		frameTimeout:    frameTimeout,
		maxRequestBytes: maxReqBytes,
		log:             log,
		sem:             make(chan struct{}, maxConns),
		ctx:             ctx,
		cancel:          cancel,
		maxPerUID:       maxPerUID,
		maxStreams:      maxStreams,
		queueSize:       queueSize,
		heartbeat:       heartbeat,
		conns:           make(map[net.Conn]struct{}),
		perUID:          make(map[uint32]int),
		subs:            make(map[*subscriber]struct{}),
	}, nil
}

// Serve accepts and handles connections until Close is called or ln returns a
// fatal error, in which case the server is closed. Returns nil after Close.
func (s *Server) Serve() error {
	var backoff time.Duration
	for {
		conn, err := s.ln.Accept()
		if err != nil {
			if s.isClosed() || errors.Is(err, net.ErrClosed) {
				s.waitHandlers()
				return nil
			}
			if isTransientAcceptError(err) {
				// Running out of descriptors or memory must not end the API
				// for the rest of the session.
				backoff = min(max(2*backoff, 5*time.Millisecond), maxAcceptBackoff)
				select {
				case <-s.ctx.Done():
				case <-time.After(backoff):
				}
				continue
			}
			_ = s.Close()
			return err
		}
		backoff = 0
		s.admit(conn)
	}
}

func isTransientAcceptError(err error) bool {
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return true
	}
	for _, errno := range []syscall.Errno{
		syscall.EMFILE, syscall.ENFILE, syscall.ENOBUFS, syscall.ENOMEM,
		syscall.ECONNABORTED, syscall.EINTR,
	} {
		if errors.Is(err, errno) {
			return true
		}
	}
	return false
}

// admit identifies the peer and starts its handler, or closes conn when the
// peer is unknown, a connection limit is reached or the server is closing.
func (s *Server) admit(conn net.Conn) {
	// Authenticate before reading or allocating any request bytes (ADR-0039 §4),
	// and before taking a slot, so that one user's excess connections never
	// count against the others.
	peer, err := s.peerFn(conn)
	if err != nil {
		s.log.Warn("localapi: peer authentication failed", "err", err.Error())
		_ = conn.Close()
		return
	}
	if !s.track(conn, peer) {
		_ = conn.Close()
		return
	}
	go func() {
		defer s.wg.Done()
		defer s.untrack(conn, peer)
		defer func() { _ = conn.Close() }()
		// A bug in the API must not take the whole VPN agent down.
		defer func() {
			if r := recover(); r != nil {
				s.log.Error("localapi: connection handler panicked", "panic", fmt.Sprint(r))
			}
		}()
		s.handleConn(conn, peer)
	}()
}

// Close stops accepting new connections, closes active connections, and waits
// a bounded time for handler goroutines to exit.
func (s *Server) Close() error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	s.cancel()
	lnErr := s.ln.Close()
	active := make([]net.Conn, 0, len(s.conns))
	for c := range s.conns {
		active = append(active, c)
	}
	s.mu.Unlock()
	for _, c := range active {
		_ = c.Close()
	}
	s.waitHandlers()
	return lnErr
}

func (s *Server) waitHandlers() {
	done := make(chan struct{})
	go func() {
		s.wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(closeGrace):
		s.log.Warn("localapi: connection handlers still running; not waiting for them")
	}
}

func (s *Server) isClosed() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.closed
}

func (s *Server) track(c net.Conn, peer Peer) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || (peer.UID != 0 && s.perUID[peer.UID] >= s.maxPerUID) {
		return false
	}
	select {
	case s.sem <- struct{}{}:
	default:
		return false
	}
	s.conns[c] = struct{}{}
	s.perUID[peer.UID]++
	// Under mu, so that it cannot race with the Wait that follows closed.
	s.wg.Add(1)
	return true
}

func (s *Server) untrack(c net.Conn, peer Peer) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.conns, c)
	if s.perUID[peer.UID]--; s.perUID[peer.UID] <= 0 {
		delete(s.perUID, peer.UID)
	}
	<-s.sem
}

func (s *Server) handleConn(conn net.Conn, peer Peer) {
	if !s.auth.AuthorizeConnect(peer) {
		s.log.Warn("localapi: unauthorized peer rejected", "uid", peer.UID, "gid", peer.GID, "pid", peer.PID)
		return
	}

	for {
		if s.ctx.Err() != nil {
			return
		}
		body, req, frameErr, err := s.readRequest(conn, peer)
		if frameErr != nil {
			// Protocol/framing error, timeout, or clean EOF: close without replying.
			if !errors.Is(frameErr, io.EOF) {
				s.log.Debug("localapi: closing connection on frame error", "uid", peer.UID, "pid", peer.PID)
			}
			return
		}

		if err != nil {
			var ce *spec.CodeError
			if errors.As(err, &ce) {
				resp := errorResponse(extractValidID(body), ce.Code, safeCodeMessage(ce.Code), ce.Details)
				_ = s.writeResponse(conn, resp)
				// Close on protocol/version errors (ADR-0039 §3.2).
				if ce.Code == spec.ErrInvalidRequest || ce.Code == spec.ErrUnsupportedVersion || ce.Code == spec.ErrPayloadTooLarge {
					return
				}
				continue
			}
			_ = s.writeResponse(conn, errorResponse(fallbackCorrelationID, spec.ErrInvalidRequest, safeCodeMessage(spec.ErrInvalidRequest), nil))
			return
		}

		if req.Cmd == spec.CmdEvents {
			// The subscription owns the connection until it ends (ADR-0039 §7.5).
			sub, refusal := s.subscribe(req)
			if refusal != nil {
				if err := s.writeResponse(conn, *refusal); err != nil {
					return
				}
				continue
			}
			s.serveEvents(conn, sub)
			return
		}

		resp, commit := s.dispatch(peer, req)
		sent, err := s.writeAudited(conn, resp)
		if err != nil {
			return
		}
		// A command takes effect only once its acceptance has been sent: a
		// client that was told otherwise, or nothing, must not find that the
		// network was opened.
		if sent && commit != nil {
			commit()
		}
	}
}

// readRequest reads and decodes one request frame. frameErr ends the
// connection without a reply; err is a decoding error of a complete frame.
func (s *Server) readRequest(conn net.Conn, peer Peer) (body []byte, req spec.Request, frameErr, err error) {
	if frameErr = conn.SetReadDeadline(time.Now().Add(s.frameTimeout)); frameErr != nil {
		return nil, req, frameErr, nil
	}
	var hdr [spec.FrameHeaderBytes]byte
	if _, frameErr = io.ReadFull(conn, hdr[:]); frameErr != nil {
		return nil, req, frameErr, nil
	}
	limit := s.maxRequestBytes
	if n := binary.BigEndian.Uint32(hdr[:]); n > limit && n <= spec.MaxBundleRequestBytes && s.mayImport(peer) {
		// Only one large body is held for reading and decoding at a time.
		wait := time.NewTimer(s.frameTimeout)
		defer wait.Stop()
		select {
		case s.largeFrame <- struct{}{}:
			defer func() { <-s.largeFrame }()
		case <-wait.C:
			return nil, req, errors.New("localapi: another large request is being read"), nil
		case <-s.ctx.Done():
			return nil, req, s.ctx.Err(), nil
		}
		limit = spec.MaxBundleRequestBytes
		if frameErr = conn.SetReadDeadline(time.Now().Add(s.frameTimeout)); frameErr != nil {
			return nil, req, frameErr, nil
		}
	}
	body, frameErr = spec.ReadFrame(io.MultiReader(bytes.NewReader(hdr[:]), conn), limit)
	if frameErr != nil {
		return nil, req, frameErr, nil
	}
	req, err = spec.DecodeRequest(body)
	return body, req, nil, err
}

// mayImport reports whether peer, already allowed to connect, may send the
// large frames of `import`.
func (s *Server) mayImport(peer Peer) bool {
	return s.importer != nil &&
		(!s.auth.RestrictControlToElevated || s.auth.AuthorizeCommand(peer, spec.CmdImport))
}

// dispatch answers one request. The returned commit, if not nil, is to be
// called after the response has been delivered.
func (s *Server) dispatch(peer Peer, req spec.Request) (spec.Response, func()) {
	// The connection is already authorized. Only the elevated tier needs a
	// second check; repeating the first one would let a flood of requests make
	// the agent re-read the user database for each.
	if s.auth.RestrictControlToElevated && IsMutatingCommand(req.Cmd) && !s.auth.AuthorizeCommand(peer, req.Cmd) {
		return errorResponse(req.ID, spec.ErrUnauthorized, "caller is not authorized for this command", nil), nil
	}

	if s.control != nil && (req.Cmd == spec.CmdConnect || req.Cmd == spec.CmdDisconnect) {
		return s.dispatchControl(req)
	}
	if s.importer != nil && req.Cmd == spec.CmdImport {
		return s.dispatchImport(req), nil
	}
	return s.answer(req), nil
}

// answer handles the commands that change nothing here.
func (s *Server) answer(req spec.Request) spec.Response {
	switch req.Cmd {
	case spec.CmdStatus:
		rep := SanitizeStatusReport(s.statusFn())
		res, err := json.Marshal(rep)
		if err != nil {
			return errorResponse(req.ID, spec.ErrInternalError, "internal error", nil)
		}
		return spec.Response{
			V:      spec.ProtocolVersion,
			ID:     req.ID,
			OK:     true,
			Result: res,
		}

	case spec.CmdImport:
		// ADR-0039 §12 D3: replace: true is never honored over IPC.
		if ip, ok := req.Decoded.(*spec.ImportParams); ok && ip.Replace {
			return errorResponse(req.ID, spec.ErrUnauthorized, "replacing an enrollment is not permitted over IPC", nil)
		}
		return errorResponse(req.ID, spec.ErrUnsupported, "command is not yet supported", nil)

	case spec.CmdConnect, spec.CmdDisconnect:
		return errorResponse(req.ID, spec.ErrUnsupported, "command is not yet supported", nil)

	default:
		return errorResponse(req.ID, spec.ErrUnknownCommand, safeCodeMessage(spec.ErrUnknownCommand), nil)
	}
}

func (s *Server) writeResponse(conn net.Conn, resp spec.Response) error {
	_, err := s.writeAudited(conn, resp)
	return err
}

// writeAudited writes resp. sent is false when the frame that went out is not
// resp but the internal_error replacing a response that failed the audit.
func (s *Server) writeAudited(conn net.Conn, resp spec.Response) (sent bool, err error) {
	body, err := json.Marshal(resp)
	if err != nil {
		return false, err
	}
	sent = true
	if err := spec.AuditAgentMessage(body); err != nil {
		s.log.Warn("localapi: outgoing message failed audit; replaced with internal_error", "err", err.Error())
		fallback := errorResponse(safeResponseID(resp.ID), spec.ErrInternalError, "internal error", nil)
		body, err = json.Marshal(fallback)
		if err != nil {
			return false, err
		}
		if auditErr := spec.AuditAgentMessage(body); auditErr != nil {
			return false, auditErr
		}
		sent = false
	}
	if err := s.writeBody(conn, body); err != nil {
		return false, err
	}
	return sent, nil
}

// writeBody writes one agent frame under a fresh write deadline. The deadline
// covers a single frame only, so an idle events stream is never cut by it.
func (s *Server) writeBody(conn net.Conn, body []byte) error {
	if err := conn.SetWriteDeadline(time.Now().Add(s.frameTimeout)); err != nil {
		return err
	}
	return spec.WriteFrame(conn, body, spec.MaxAgentFrameBytes)
}

func errorResponse(id, code, message string, details map[string]any) spec.Response {
	retryable, ok := spec.RetryableForCode(code)
	if !ok {
		code = spec.ErrInternalError
		retryable = true
	}
	msg := sanitizeFreeText(message)
	return spec.Response{
		V:  spec.ProtocolVersion,
		ID: safeResponseID(id),
		OK: false,
		Error: &spec.ErrorObject{
			Code:      code,
			Message:   msg,
			Retryable: retryable,
			Details:   details,
		},
	}
}

func safeCodeMessage(code string) string {
	switch code {
	case spec.ErrInvalidRequest:
		return "invalid request"
	case spec.ErrUnknownCommand:
		return "unknown command"
	case spec.ErrUnsupportedVersion:
		return "unsupported protocol version"
	case spec.ErrUnauthorized:
		return "unauthorized"
	case spec.ErrPayloadTooLarge:
		return "request frame exceeds maximum size"
	case spec.ErrUnsupported:
		return "command is not yet supported"
	default:
		return "internal error"
	}
}

func safeResponseID(id string) string {
	if spec.IsValidID(id) {
		return id
	}
	return fallbackCorrelationID
}

func extractValidID(raw []byte) string {
	var env struct {
		ID string `json:"id"`
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	if err := dec.Decode(&env); err != nil {
		return fallbackCorrelationID
	}
	return safeResponseID(env.ID)
}

// SanitizeStatusReport ensures rep conforms to ADR-0039 §7.2 and §10 before
// serialization: valid state/mode, API version range populated, sanitized
// free-text fields bounded to 512 UTF-8 bytes, and redacted if they fail
// spec.AuditAgentMessage.
func SanitizeStatusReport(rep spec.StatusReport) spec.StatusReport {
	if !spec.IsValidState(rep.State) {
		rep.State = spec.StateStopped
	}
	if rep.Mode != "" && !spec.IsValidMode(rep.Mode) {
		rep.Mode = ""
	}
	if rep.PID < 0 {
		rep.PID = 0
	}
	if rep.UptimeSeconds < 0 {
		rep.UptimeSeconds = 0
	}
	if rep.StartedAt != nil && *rep.StartedAt == "" {
		rep.StartedAt = nil
	}
	if rep.UpdatedAt != nil && *rep.UpdatedAt == "" {
		rep.UpdatedAt = nil
	}
	if rep.BundleSoftExpiryAt != nil && *rep.BundleSoftExpiryAt == "" {
		rep.BundleSoftExpiryAt = nil
	}
	// Identifiers come from the path config, which may name a node by address.
	// Blank the offending one instead of failing the whole report.
	for _, f := range []struct {
		name  string
		value *string
	}{
		{"path_id", &rep.PathID}, {"server", &rep.Server}, {"exit", &rep.Exit},
		{"transport", &rep.Transport}, {"path_state", &rep.PathState},
	} {
		*f.value = auditOrRedactStatusField(f.name, sanitizeFreeText(*f.value), "")
	}
	rep.LastError = auditOrRedactStatusField("last_error", sanitizeFreeText(rep.LastError), "error details redacted")
	rep.Warning = auditOrRedactStatusField("warning", sanitizeFreeText(rep.Warning), "warning details redacted")

	minV := spec.MinProtocolVersion
	maxV := spec.MaxProtocolVersion
	rep.APIMin = &minV
	rep.APIMax = &maxV
	return rep
}

func auditOrRedactStatusField(field, value, redacted string) string {
	if value == "" {
		return ""
	}
	probe, err := json.Marshal(map[string]any{
		"v":  spec.ProtocolVersion,
		"id": "audit-probe",
		"ok": true,
		"result": map[string]string{
			field: value,
		},
	})
	if err != nil {
		return redacted
	}
	if err := spec.AuditAgentMessage(probe); err != nil {
		return redacted
	}
	return value
}

func sanitizeFreeText(s string) string {
	if s == "" {
		return ""
	}
	var b strings.Builder
	b.Grow(len(s))
	lastSpace := false
	for _, r := range s {
		if unicode.IsControl(r) {
			if !lastSpace {
				b.WriteByte(' ')
				lastSpace = true
			}
			continue
		}
		b.WriteRune(r)
		lastSpace = r == ' '
	}
	out := strings.TrimSpace(b.String())
	if len(out) <= spec.MaxSanitizedMessageBytes {
		return out
	}
	// Truncate on a UTF-8 rune boundary.
	n := spec.MaxSanitizedMessageBytes
	for n > 0 && !utf8.RuneStart(out[n]) {
		n--
	}
	return strings.TrimSpace(out[:n])
}

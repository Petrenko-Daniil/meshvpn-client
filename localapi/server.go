package localapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"strings"
	"sync"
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

// Config configures a local API Server.
type Config struct {
	// Peer returns kernel-authenticated peer credentials for each accepted conn.
	Peer PeerFunc
	// Auth evaluates connect and per-command authorization (zero value denies all).
	Auth AuthPolicy
	// Status supplies the snapshot for the `status` command.
	Status StatusFunc
	// MaxConnections bounds concurrent accepted connections (default: spec.DefaultMaxConnections).
	MaxConnections int
	// FrameTimeout bounds frame reads and writes (default: spec.DefaultFrameTimeout).
	FrameTimeout time.Duration
	// MaxRequestBytes caps incoming request frame length before allocation.
	// Defaults to spec.DefaultMaxRequestBytes (128 KiB), which is the stricter
	// cap while `import` (bundle) is not implemented.
	MaxRequestBytes uint32
	// Logger receives sanitized operational warnings (optional).
	Logger *slog.Logger
}

// Server serves the v1 local agent IPC API over a supplied net.Listener.
//
// In this step only `status` is implemented; the remaining v1 commands return
// well-formed `unsupported` error responses (or `unauthorized` when forbidden by
// AuthPolicy or ADR-0039 §12 D3). Every outgoing message is checked by
// spec.AuditAgentMessage before transmission.
type Server struct {
	ln              net.Listener
	peerFn          PeerFunc
	auth            AuthPolicy
	statusFn        StatusFunc
	frameTimeout    time.Duration
	maxRequestBytes uint32
	log             *slog.Logger
	sem             chan struct{}

	ctx    context.Context
	cancel context.CancelFunc

	mu     sync.Mutex
	conns  map[net.Conn]struct{}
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
		frameTimeout:    frameTimeout,
		maxRequestBytes: maxReqBytes,
		log:             log,
		sem:             make(chan struct{}, maxConns),
		ctx:             ctx,
		cancel:          cancel,
		conns:           make(map[net.Conn]struct{}),
	}, nil
}

// Serve accepts and handles connections until Close is called or ln returns a
// fatal error. Returns nil after Close.
func (s *Server) Serve() error {
	for {
		conn, err := s.ln.Accept()
		if err != nil {
			if s.isClosed() || errors.Is(err, net.ErrClosed) {
				s.wg.Wait()
				return nil
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				continue
			}
			s.wg.Wait()
			return err
		}

		select {
		case s.sem <- struct{}{}:
		default:
			_ = conn.Close()
			continue
		}

		if !s.trackConn(conn) {
			<-s.sem
			_ = conn.Close()
			s.wg.Wait()
			return nil
		}

		s.wg.Add(1)
		go func(c net.Conn) {
			defer s.wg.Done()
			defer func() { <-s.sem }()
			defer s.untrackConn(c)
			defer func() { _ = c.Close() }()
			s.handleConn(c)
		}(conn)
	}
}

// Close stops accepting new connections, closes active connections, and waits
// for handler goroutines to exit.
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
	s.wg.Wait()
	return lnErr
}

func (s *Server) isClosed() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.closed
}

func (s *Server) trackConn(c net.Conn) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return false
	}
	s.conns[c] = struct{}{}
	return true
}

func (s *Server) untrackConn(c net.Conn) {
	s.mu.Lock()
	delete(s.conns, c)
	s.mu.Unlock()
}

func (s *Server) handleConn(conn net.Conn) {
	// Authenticate peer before reading or allocating any request bytes (ADR-0039 §4).
	peer, err := s.peerFn(conn)
	if err != nil {
		s.log.Warn("localapi: peer authentication failed", "err", err.Error())
		return
	}
	if !s.auth.AuthorizeConnect(peer) {
		s.log.Warn("localapi: unauthorized peer rejected", "uid", peer.UID, "gid", peer.GID, "pid", peer.PID)
		return
	}

	for {
		if s.ctx.Err() != nil {
			return
		}
		if err := conn.SetReadDeadline(time.Now().Add(s.frameTimeout)); err != nil {
			return
		}
		body, err := spec.ReadFrame(conn, s.maxRequestBytes)
		if err != nil {
			// Protocol/framing error, timeout, or clean EOF: close without replying.
			if !strings.Contains(err.Error(), "read frame header: EOF") {
				s.log.Debug("localapi: closing connection on frame error", "uid", peer.UID, "pid", peer.PID)
			}
			return
		}

		req, err := spec.DecodeRequest(body)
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

		resp := s.dispatch(peer, req)
		if err := s.writeResponse(conn, resp); err != nil {
			return
		}
	}
}

func (s *Server) dispatch(peer Peer, req spec.Request) spec.Response {
	if !s.auth.AuthorizeCommand(peer, req.Cmd) {
		return errorResponse(req.ID, spec.ErrUnauthorized, "caller is not authorized for this command", nil)
	}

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

	case spec.CmdConnect, spec.CmdDisconnect, spec.CmdEvents:
		return errorResponse(req.ID, spec.ErrUnsupported, "command is not yet supported", nil)

	default:
		return errorResponse(req.ID, spec.ErrUnknownCommand, safeCodeMessage(spec.ErrUnknownCommand), nil)
	}
}

func (s *Server) writeResponse(conn net.Conn, resp spec.Response) error {
	body, err := json.Marshal(resp)
	if err != nil {
		return err
	}
	if err := spec.AuditAgentMessage(body); err != nil {
		s.log.Warn("localapi: outgoing message failed audit; replaced with internal_error", "err", err.Error())
		fallback := errorResponse(safeResponseID(resp.ID), spec.ErrInternalError, "internal error", nil)
		body, err = json.Marshal(fallback)
		if err != nil {
			return err
		}
		if auditErr := spec.AuditAgentMessage(body); auditErr != nil {
			return auditErr
		}
	}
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

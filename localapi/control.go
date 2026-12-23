package localapi

import (
	"context"
	"encoding/json"
	"errors"

	spec "meshvpn.local/spec/localapi"
)

// Errors a Controller returns to have the matching wire code sent. Any other
// error is answered with internal_error and its text stays in the log.
var (
	// ErrBusy means another state transition is in progress.
	ErrBusy = errors.New("localapi: another state transition is in progress")
	// ErrNotEnrolled means no enrollment or bundle is installed.
	ErrNotEnrolled = errors.New("localapi: device is not enrolled")
	// ErrAlreadyEnrolled means an invite would replace an enrollment.
	ErrAlreadyEnrolled = errors.New("localapi: device is already enrolled")
	// ErrInvalidInput means the invite or bundle failed verification.
	ErrInvalidInput = errors.New("localapi: input failed verification")
	// ErrStaleBundle means the bundle is older than the installed one.
	ErrStaleBundle = errors.New("localapi: bundle is older than the installed one")
	// ErrTimeout means the deadline of the request expired.
	ErrTimeout = errors.New("localapi: deadline expired")
	// ErrUnsupported means this mode of the agent cannot do what was asked.
	ErrUnsupported = errors.New("localapi: not supported in this mode")
)

// Controller drives the VPN session on behalf of `connect` and `disconnect`
// (ADR-0039 §7.3, §7.4). Methods are called from connection handlers, possibly
// concurrently, and must not block.
type Controller interface {
	// Connect asks for the session to be started or maintained and returns
	// the resulting status.
	Connect() (spec.StatusReport, error)
	// Disconnect checks that a clean stop can be accepted and returns the
	// status to report. It changes nothing: the stop begins when commit is
	// called, which the server does only after the acceptance was sent.
	// commit must not block.
	Disconnect() (status spec.StatusReport, commit func(), err error)
}

// dispatchControl runs connect or disconnect for an authorized caller.
func (s *Server) dispatchControl(req spec.Request) (spec.Response, func()) {
	var (
		status spec.StatusReport
		commit func()
		err    error
	)
	if req.Cmd == spec.CmdConnect {
		status, err = s.control.Connect()
	} else {
		status, commit, err = s.control.Disconnect()
	}
	if err != nil {
		return s.controlError(req.ID, err), nil
	}
	// DisconnectResult has the same shape.
	res, err := json.Marshal(spec.ConnectResult{Accepted: true, Status: SanitizeStatusReport(status)})
	if err != nil {
		return errorResponse(req.ID, spec.ErrInternalError, "internal error", nil), nil
	}
	return spec.Response{V: spec.ProtocolVersion, ID: req.ID, OK: true, Result: res}, commit
}

// Importer performs `import` (ADR-0039 §7.6). The server calls it only for an
// authorized caller and never with replace set. ctx bounds the whole import;
// nothing may be installed after it ended. Implementations allow one import
// at a time and answer ErrBusy otherwise. Returned errors are mapped to wire
// codes by identity only: their text is neither sent nor logged.
type Importer interface {
	Import(ctx context.Context, params *spec.ImportParams) (spec.ImportResult, error)
}

// dispatchImport runs import for an authorized caller.
func (s *Server) dispatchImport(req spec.Request) spec.Response {
	params, ok := req.Decoded.(*spec.ImportParams)
	if !ok {
		return errorResponse(req.ID, spec.ErrInternalError, "internal error", nil)
	}
	// ADR-0039 §12 D3: replace: true is never honored over IPC.
	if params.Replace {
		return errorResponse(req.ID, spec.ErrUnauthorized, "replacing an enrollment is not permitted over IPC", nil)
	}
	ctx, cancel := context.WithTimeout(s.ctx, s.importTimeout)
	defer cancel()
	result, err := s.importer.Import(ctx, params)
	if err != nil {
		return s.importError(req.ID, err)
	}
	res, err := json.Marshal(result)
	if err != nil {
		return errorResponse(req.ID, spec.ErrInternalError, "internal error", nil)
	}
	return spec.Response{V: spec.ProtocolVersion, ID: req.ID, OK: true, Result: res}
}

// importError never uses err's text: it may quote the invite or the bundle.
func (s *Server) importError(id string, err error) spec.Response {
	code, msg := spec.ErrInternalError, "internal error"
	for _, m := range []struct {
		err       error
		code, msg string
	}{
		{ErrBusy, spec.ErrBusy, "another state transition is in progress"},
		{ErrNotEnrolled, spec.ErrNotEnrolled, "device is not enrolled"},
		{ErrAlreadyEnrolled, spec.ErrAlreadyEnrolled, "device is already enrolled"},
		{ErrInvalidInput, spec.ErrInvalidInput, "input failed verification"},
		{ErrStaleBundle, spec.ErrStaleBundle, "bundle is older than the installed one"},
		{ErrTimeout, spec.ErrTimeout, "import deadline expired"},
		{ErrUnsupported, spec.ErrUnsupported, "import is not possible on this device (is the device key generated?)"},
	} {
		if errors.Is(err, m.err) {
			code, msg = m.code, m.msg
			break
		}
	}
	s.log.Warn("localapi: import failed", "code", code)
	return errorResponse(id, code, msg, nil)
}

func (s *Server) controlError(id string, err error) spec.Response {
	switch {
	case errors.Is(err, ErrBusy):
		return errorResponse(id, spec.ErrBusy, "another state transition is in progress", nil)
	case errors.Is(err, ErrNotEnrolled):
		return errorResponse(id, spec.ErrNotEnrolled, "device is not enrolled", nil)
	case errors.Is(err, ErrUnsupported):
		return errorResponse(id, spec.ErrUnsupported, "command is not supported in this mode", nil)
	default:
		s.log.Warn("localapi: control command failed", "err", err.Error())
		return errorResponse(id, spec.ErrInternalError, "internal error", nil)
	}
}

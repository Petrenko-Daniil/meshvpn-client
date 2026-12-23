package localapi

import (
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

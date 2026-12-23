package main

import (
	"context"
	"errors"
	"net"
	"net/http"
	"time"

	"meshvpn.local/client/enroll"
	"meshvpn.local/client/localapi"
	"meshvpn.local/core/bundle"
	spec "meshvpn.local/spec/localapi"
)

// ipcRequestTimeout bounds each authority request of an `import`; the server
// bounds the import as a whole.
const ipcRequestTimeout = 20 * time.Second

// enrollment is all that the local API `import` may do to the state
// directory `up` was started with: create an enrollment where there is none,
// or install a bundle under the existing one. *enroll.Manager implements it.
// Neither method takes a path.
type enrollment interface {
	EnrollNew(ctx context.Context, inv *enroll.Invite) (*enroll.UpdateResult, error)
	ImportBytes(ctx context.Context, raw []byte) (*enroll.InstallResult, error)
}

var _ localapi.Importer = (*sessionController)(nil)

func newIPCEnrollment(stateDir string) enrollment {
	mgr := enroll.NewManager(stateDir)
	mgr.Client.Timeout = ipcRequestTimeout
	return mgr
}

// Import runs one `import` at a time, and none while a session is coming up or
// going down. The running session is not restarted here: the background
// updater or the next session puts the installed bundle into service.
func (c *sessionController) Import(ctx context.Context, params *spec.ImportParams) (spec.ImportResult, error) {
	var none spec.ImportResult
	if c.imports == nil {
		return none, localapi.ErrUnsupported
	}
	c.mu.Lock()
	if c.exiting || c.importing || (c.phase != phaseUp && c.phase != phaseDisconnected) {
		c.mu.Unlock()
		return none, localapi.ErrBusy
	}
	c.importing = true
	c.mu.Unlock()
	defer func() {
		c.mu.Lock()
		c.importing = false
		c.mu.Unlock()
	}()

	// The server refuses this too; never rely on that alone.
	if params.Replace {
		return none, localapi.ErrUnsupported
	}
	switch params.Kind {
	case spec.ImportKindInvite:
		// ParseInviteArg, not ParseInvite: the latter reads a file when the
		// argument is not an invite.
		inv, err := enroll.ParseInviteArg(params.Payload)
		if err != nil {
			return none, localapi.ErrInvalidInput
		}
		res, err := c.imports.EnrollNew(ctx, inv)
		if err != nil {
			return none, importErr(ctx, err)
		}
		return importResult(params.Kind, spec.ImportResultEnrolled, res.Seq, res.Verified), nil
	case spec.ImportKindBundle:
		res, err := c.imports.ImportBytes(ctx, params.DecodedBundle)
		if err != nil {
			return none, importErr(ctx, err)
		}
		outcome := spec.ImportResultUpdated
		if res.Result == bundle.ResultDuplicate {
			outcome = spec.ImportResultNotModified
		}
		return importResult(params.Kind, outcome, res.Seq, res.Verified), nil
	}
	return none, localapi.ErrInvalidInput
}

func importResult(kind, outcome string, seq uint64, v *bundle.Verified) spec.ImportResult {
	out := spec.ImportResult{Kind: kind, Result: outcome, BundleSeq: seq}
	if at := enroll.SoftExpiryAt(v); !at.IsZero() {
		s := at.UTC().Format(time.RFC3339)
		out.BundleSoftExpiryAt = &s
	}
	return out
}

// importErr reduces an enrollment error to the localapi error that selects
// the wire code. The original is dropped: it may name authorities or files.
func importErr(ctx context.Context, err error) error {
	var ae *enroll.AuthorityError
	var ne net.Error
	// Empty unless err is about the content of a bundle, CBOR errors included.
	code := bundle.Code(err)
	switch {
	case errors.Is(err, enroll.ErrAlreadyEnrolled):
		return localapi.ErrAlreadyEnrolled
	case ctx.Err() != nil:
		return localapi.ErrTimeout
	case errors.Is(err, enroll.ErrNotEnrolled):
		return localapi.ErrNotEnrolled
	case errors.Is(err, enroll.ErrKeyNotFound):
		// `import` never generates keys (ADR-0039 §6).
		return localapi.ErrUnsupported
	case code == bundle.CodeRollback || code == bundle.CodeStaleChain:
		return localapi.ErrStaleBundle
	case code != "":
		return localapi.ErrInvalidInput
	case errors.As(err, &ae) && (ae.HTTPStatus == http.StatusUnauthorized || ae.HTTPStatus == http.StatusForbidden):
		return localapi.ErrInvalidInput
	case errors.As(err, &ne) && ne.Timeout():
		return localapi.ErrTimeout
	default:
		return errors.New("import failed")
	}
}

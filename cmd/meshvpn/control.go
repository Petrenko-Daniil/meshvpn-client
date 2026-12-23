package main

import (
	"os"
	"sync"

	"meshvpn.local/client/localapi"
	spec "meshvpn.local/spec/localapi"
)

// sigDisconnect stops `up` on a local API `disconnect`: a clean user stop,
// except that a failed cleanup leaves the kill switch armed (ADR-0039 §7.4).
const sigDisconnect = shutdownSignal("DISCONNECT")

// sessionController is the localapi.Controller of one `meshvpn up` process.
// The process is its session: there is nothing to start once it runs, and a
// disconnect ends it, after which no API is left to serve `connect`.
type sessionController struct {
	status func() statusReport
	// enrolled reports whether an active bundle is installed.
	enrolled func() bool
	// fromBundle is false when `up` runs a --paths file.
	fromBundle bool
	// stop receives sigDisconnect once.
	stop chan os.Signal
	// imports performs `import`; nil answers unsupported.
	imports enrollment

	mu       sync.Mutex
	ready    bool
	stopping bool
	// importing is true while an `import` runs: it excludes another import
	// and the other mutating commands (ADR-0039 §7.3, §8).
	importing bool
}

var _ localapi.Controller = (*sessionController)(nil)

func newSessionController(status func() statusReport, enrolled func() bool, fromBundle bool) *sessionController {
	return &sessionController{
		status:     status,
		enrolled:   enrolled,
		fromBundle: fromBundle,
		stop:       make(chan os.Signal, 1),
	}
}

// setReady marks the end of startup: from now on a stop can be taken.
func (c *sessionController) setReady() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.ready = true
}

// setStopping marks that the session is being torn down, whatever asked.
func (c *sessionController) setStopping() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.stopping = true
}

// Connect changes nothing: a running `up` already maintains its session.
func (c *sessionController) Connect() (spec.StatusReport, error) {
	c.mu.Lock()
	busy := c.stopping || c.importing
	c.mu.Unlock()
	if busy {
		return spec.StatusReport{}, localapi.ErrBusy
	}
	if !c.enrolled() {
		return spec.StatusReport{}, localapi.ErrNotEnrolled
	}
	if !c.fromBundle {
		// The running session is not the one `connect` is defined to start.
		return spec.StatusReport{}, localapi.ErrUnsupported
	}
	return c.status().toLocalAPI(), nil
}

// Disconnect is refused with busy during startup, which therefore always ends
// with the kill switch in place.
func (c *sessionController) Disconnect() (spec.StatusReport, func(), error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.importing || (!c.ready && !c.stopping) {
		return spec.StatusReport{}, nil, localapi.ErrBusy
	}
	rep := c.status()
	rep.State = statusStopping
	return rep.toLocalAPI(), c.requestStop, nil
}

func (c *sessionController) requestStop() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.stopping {
		return
	}
	c.stopping = true
	c.stop <- sigDisconnect
}

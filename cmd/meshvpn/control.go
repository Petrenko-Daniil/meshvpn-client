package main

import (
	"os"
	"sync"

	"meshvpn.local/client/localapi"
	spec "meshvpn.local/spec/localapi"
)

// sigDisconnect ends the running session on a local API `disconnect`: a clean
// user stop that leaves the process idle, except that a failed cleanup leaves
// the kill switch armed (ADR-0039 §7.4).
const sigDisconnect = shutdownSignal("DISCONNECT")

// sessionPhase is where `up` is between bringing a session up and tearing it
// down. Whether the process itself is going down is tracked separately.
type sessionPhase int

const (
	// phaseStarting is the first startup, before any session was up.
	phaseStarting sessionPhase = iota
	phaseUp
	phaseStopping
	// phaseDisconnected: a `disconnect` removed the session and the kill
	// switch; the process stays to serve the local API. It is kept in memory
	// only, so a restarted `up` is connected again.
	phaseDisconnected
	// phaseConnecting is a `connect` bringing a new session up.
	phaseConnecting
)

// sessionController is the localapi.Controller of one `meshvpn up` process.
// The process outlives its sessions: `disconnect` ends the running one and
// `connect` asks runUp for the next.
type sessionController struct {
	status func() statusReport
	// enrolled reports whether an active bundle is installed.
	enrolled func() bool
	// stop receives sigDisconnect once per session.
	stop chan os.Signal
	// connect receives one request per `connect` accepted while
	// disconnected.
	connect chan struct{}
	// imports performs `import`; nil answers unsupported.
	imports enrollment

	mu sync.Mutex
	// fromBundle is false when `up` runs a --paths file.
	fromBundle bool
	phase      sessionPhase
	// exiting is set once the process is going down.
	exiting bool
	// session counts the sessions that came up, so that a late commit of a
	// `disconnect` cannot stop a later session.
	session int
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
		connect:    make(chan struct{}, 1),
	}
}

// setReady marks a session as up: from now on a stop can be taken.
func (c *sessionController) setReady() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.phase = phaseUp
	c.session++
}

// setStopping marks that the process is going down, whatever asked.
func (c *sessionController) setStopping() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.exiting = true
}

// setDisconnected marks that no session runs and `connect` may start one.
func (c *sessionController) setDisconnected() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.phase = phaseDisconnected
}

// setFromBundle records the configuration source of the latest session.
func (c *sessionController) setFromBundle(v bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.fromBundle = v
}

// Connect changes nothing while a session is up or coming up. After a
// disconnect it asks for the session `up` is configured for (its enrolled
// bundle, or the same --paths file) to be started again.
func (c *sessionController) Connect() (spec.StatusReport, error) {
	enrolled := c.enrolled()
	c.mu.Lock()
	defer c.mu.Unlock()
	switch {
	case c.exiting || c.importing || c.phase == phaseStopping:
		return spec.StatusReport{}, localapi.ErrBusy
	case c.phase == phaseDisconnected:
		if !enrolled && c.fromBundle {
			return spec.StatusReport{}, localapi.ErrNotEnrolled
		}
		c.phase = phaseConnecting
		c.connect <- struct{}{} // never blocks: one per disconnected phase
		return c.startingStatus(), nil
	case c.phase == phaseConnecting:
		return c.startingStatus(), nil
	case !enrolled:
		return spec.StatusReport{}, localapi.ErrNotEnrolled
	case !c.fromBundle:
		// The running session is not the one `connect` is defined to start.
		return spec.StatusReport{}, localapi.ErrUnsupported
	}
	return c.status().toLocalAPI(), nil
}

// startingStatus is the answer to a `connect` that starts a session, whether
// or not runUp has updated the status yet.
func (c *sessionController) startingStatus() spec.StatusReport {
	rep := c.status()
	rep.State, rep.Running, rep.LastError = statusStarting, true, ""
	return rep.toLocalAPI()
}

// Disconnect is refused with busy while a session is coming up, which
// therefore always ends with the kill switch in place.
func (c *sessionController) Disconnect() (spec.StatusReport, func(), error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.importing || (!c.exiting && (c.phase == phaseStarting || c.phase == phaseConnecting)) {
		return spec.StatusReport{}, nil, localapi.ErrBusy
	}
	rep := c.status()
	if c.phase == phaseDisconnected && !c.exiting {
		return rep.toLocalAPI(), nil, nil
	}
	rep.State = statusStopping
	session := c.session
	return rep.toLocalAPI(), func() { c.requestStop(session) }, nil
}

func (c *sessionController) requestStop(session int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.exiting || c.phase != phaseUp || c.session != session {
		return
	}
	c.phase = phaseStopping
	c.stop <- sigDisconnect
}

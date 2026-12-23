package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"meshvpn.local/client/agent"
	"meshvpn.local/client/enroll"
	"meshvpn.local/client/pathconf"
	"meshvpn.local/core/authurl"
	"meshvpn.local/core/hlc"
	"meshvpn.local/core/path"
	spec "meshvpn.local/spec/localapi"
)

const (
	statusFileName = "status.json"
	maxStatusErr   = 512
	// geoReloadErrorPrefix marks status errors of a failed geo-split reload.
	geoReloadErrorPrefix = "geo-split reload: "
	// connectErrorPrefix marks a `connect` that left the client disconnected.
	connectErrorPrefix = "connect: "
	softExpiryWarning  = "active bundle is past soft expiry; run 'meshvpn bundle update' when online"

	statusStarting   = "starting"
	statusConnecting = "connecting"
	statusConnected  = "connected"
	statusDegraded   = "degraded"
	statusNoPath     = "no_path"
	statusStopping   = "stopping"
	statusStopped    = "stopped"
	statusError      = "error"
)

// statusReport is the secret-free runtime status written to status.json in
// the state directory and printed by `meshvpn status [--json]`.
//
// Only logical node IDs, transport profile IDs, lifecycle state, uptime, and
// sanitized error messages are included; addresses, credentials, keys, SNIs,
// outbound definitions, and raw dial details are never stored.
type statusReport struct {
	State              string    `json:"state"`
	Mode               string    `json:"mode,omitempty"`
	PID                int       `json:"pid,omitempty"`
	Running            bool      `json:"running"`
	StartedAt          time.Time `json:"started_at,omitempty"`
	UpdatedAt          time.Time `json:"updated_at,omitempty"`
	UptimeSeconds      int64     `json:"uptime_seconds"`
	PathID             string    `json:"path_id,omitempty"`
	Server             string    `json:"server"`
	Exit               string    `json:"exit,omitempty"`
	Transport          string    `json:"transport"`
	PathState          string    `json:"path_state,omitempty"`
	LastError          string    `json:"last_error"`
	BundleSeq          uint64    `json:"bundle_seq,omitempty"`
	BundleSoftExpired  bool      `json:"bundle_soft_expired,omitempty"`
	BundleSoftExpiryAt time.Time `json:"bundle_soft_expiry_at,omitempty"`
	Warning            string    `json:"warning,omitempty"`
}

// statusPathMeta holds only the non-secret fields of a pathconf.Entry.
type statusPathMeta struct {
	entry     string
	exit      string
	transport string
}

func statusFilePath(stateDir string) string {
	return filepath.Join(stateDir, statusFileName)
}

func cmdStatus(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("status", flag.ContinueOnError)
	fs.SetOutput(stderr)
	stateDir := fs.String("state-dir", "", "client state directory (default: platform state dir)")
	asJSON := fs.Bool("json", false, "output structured JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return errors.New("no positional arguments")
	}
	stateDirPath := resolveStateDir(*stateDir)
	now := time.Now().UTC()
	rep, err := readStatus(stateDirPath, now, processAlive)
	if err != nil {
		return err
	}
	applyStateSoftExpiry(stateDirPath, &rep, now)
	auth := authoritiesView(stateDirPath)
	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(statusOutput{statusReport: rep, Authorities: auth})
	}
	formatStatus(stdout, rep)
	formatAuthorities(stdout, auth)
	return nil
}

// statusOutput is the JSON form of `meshvpn status`: the runtime status plus
// the authority addresses in use (redacted to scheme://host:port).
type statusOutput struct {
	statusReport
	Authorities *authorityView `json:"authorities,omitempty"`
}

// authorityView is the non-secret summary of the authority addresses in use.
type authorityView struct {
	Source    string   `json:"source"`
	Entries   int      `json:"entries"`
	Fallback  int      `json:"fallback"`
	Rejected  bool     `json:"rejected"`
	Addresses []string `json:"addresses"`
}

// authoritiesView returns the authority addresses of the enrolled state in
// stateDir, or nil when there is no readable state.
func authoritiesView(stateDir string) *authorityView {
	store := enroll.NewStore(stateDir)
	st, err := store.LoadState()
	if err != nil {
		return nil
	}
	info := store.AuthorityListStatus(st)
	v := &authorityView{
		Source:    info.Source,
		Entries:   len(info.Addresses),
		Fallback:  info.Fallback,
		Rejected:  info.Rejected,
		Addresses: []string{},
	}
	for _, a := range info.Addresses {
		v.Addresses = append(v.Addresses, authurl.Redact(a.URL))
	}
	return v
}

func formatAuthorities(w io.Writer, v *authorityView) {
	if v == nil {
		return
	}
	_, _ = fmt.Fprintf(w, "authorities: %s, entries=%d\n", v.Source, v.Entries)
	for _, a := range v.Addresses {
		_, _ = fmt.Fprintf(w, "  %s\n", a)
	}
	if v.Rejected {
		_, _ = fmt.Fprintf(w, "authorities: the stored authority list was rejected; see 'meshvpn doctor'\n")
	}
}

func formatStatus(w io.Writer, r statusReport) {
	_, _ = fmt.Fprintf(w, "state: %s\n", r.State)
	if r.Server != "" {
		if r.Exit != "" {
			_, _ = fmt.Fprintf(w, "server: %s -> %s\n", r.Server, r.Exit)
		} else {
			_, _ = fmt.Fprintf(w, "server: %s\n", r.Server)
		}
	}
	if r.Transport != "" {
		_, _ = fmt.Fprintf(w, "transport: %s\n", r.Transport)
	}
	if r.Running {
		_, _ = fmt.Fprintf(w, "uptime: %s\n", (time.Duration(r.UptimeSeconds) * time.Second).String())
	} else {
		_, _ = fmt.Fprintf(w, "uptime: 0s\n")
	}
	if r.BundleSeq > 0 {
		_, _ = fmt.Fprintf(w, "bundle_seq: %d\n", r.BundleSeq)
	}
	if r.Warning != "" {
		_, _ = fmt.Fprintf(w, "warning: %s\n", r.Warning)
	}
	if r.LastError != "" {
		_, _ = fmt.Fprintf(w, "last_error: %s\n", r.LastError)
	}
}

func applyStateSoftExpiry(stateDir string, rep *statusReport, now time.Time) {
	if rep == nil || !rep.BundleSoftExpiryAt.IsZero() {
		return
	}
	st, err := enroll.NewStore(stateDir).LoadState()
	if err != nil || st.Bundle == nil || st.Bundle.NotAfter == 0 {
		return
	}
	notAfter := time.UnixMilli(hlc.FromUint64(st.Bundle.NotAfter).Physical()).UTC()
	rep.BundleSoftExpiryAt = notAfter
	if rep.BundleSeq == 0 {
		rep.BundleSeq = st.Bundle.Seq
	}
	if now.After(notAfter) {
		rep.BundleSoftExpired = true
		rep.Warning = softExpiryWarning
	}
}

func applySoftExpiry(rep *statusReport, now time.Time) {
	if rep == nil || rep.BundleSoftExpiryAt.IsZero() {
		return
	}
	if now.After(rep.BundleSoftExpiryAt) {
		rep.BundleSoftExpired = true
		rep.Warning = softExpiryWarning
	} else {
		rep.BundleSoftExpired = false
		if rep.Warning == softExpiryWarning {
			rep.Warning = ""
		}
	}
}

func readStatus(stateDir string, now time.Time, alive func(int) bool) (statusReport, error) {
	b, err := retryStatusIO(func() ([]byte, error) {
		return readStatusFile(statusFilePath(stateDir))
	}, isStatusRetryable, time.Sleep)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return statusReport{State: statusStopped}, nil
		}
		return statusReport{}, err
	}
	var rep statusReport
	if err := json.Unmarshal(b, &rep); err != nil {
		return statusReport{}, fmt.Errorf("status: %w", err)
	}
	if rep.State == "" {
		rep.State = statusStopped
	}
	if rep.Running && !alive(rep.PID) {
		rep.Running = false
		rep.State = statusStopped
		rep.UptimeSeconds = 0
		applySoftExpiry(&rep, now)
		return rep, nil
	}
	if rep.Running && !rep.StartedAt.IsZero() {
		sec := int64(now.Sub(rep.StartedAt).Seconds())
		if sec < 0 {
			sec = 0
		}
		rep.UptimeSeconds = sec
	} else if !rep.Running {
		rep.UptimeSeconds = 0
	}
	applySoftExpiry(&rep, now)
	return rep, nil
}

// statusWriter maintains the running process's status.json atomically.
type statusWriter struct {
	path string
	log  *slog.Logger
	now  func() time.Time

	mu               sync.Mutex
	rep              statusReport
	prevPathID       string
	paths            map[path.PathID]statusPathMeta
	agent            *agent.Agent
	softExpiryWarned bool

	// events receives the changes of the local API events stream (nil while
	// the local API is not running). lastWire is the last state published.
	events   eventPublisher
	lastWire spec.StatusReport
}

// eventPublisher receives the changes that the local API events stream
// reports (ADR-0039 §7.5). *localapi.Server implements it.
type eventPublisher interface {
	Publish(eventType string, data any)
}

func (sw *statusWriter) setEvents(p eventPublisher) {
	if sw == nil {
		return
	}
	sw.mu.Lock()
	sw.events = p
	sw.mu.Unlock()
}

// publishLocked emits the events implied by the state that was just written.
// It compares with the last published state, so that only real changes are
// sent: timing fields alone never produce an event.
func (sw *statusWriter) publishLocked(now time.Time) {
	if sw.events == nil {
		return
	}
	rep := sw.rep
	applySoftExpiry(&rep, now)
	wire := rep.toLocalAPI()
	prev := sw.lastWire
	sw.lastWire = wire

	if statusKey(prev) != statusKey(wire) {
		sw.events.Publish(spec.EventStatusChanged, wire)
	}
	if prev.PathID != wire.PathID || prev.Server != wire.Server || prev.Exit != wire.Exit ||
		prev.Transport != wire.Transport || prev.PathState != wire.PathState {
		reason := "path_state"
		switch {
		case wire.PathID == "":
			reason = "path_cleared"
		case prev.PathID != wire.PathID:
			reason = "path_selected"
		}
		sw.events.Publish(spec.EventPathChanged, spec.PathChangedData{
			PathID:    wire.PathID,
			Server:    wire.Server,
			Exit:      wire.Exit,
			Transport: wire.Transport,
			PathState: wire.PathState,
			Reason:    reason,
		})
	}
	if prev.BundleSeq != wire.BundleSeq || prev.BundleSoftExpired != wire.BundleSoftExpired ||
		!sameOptionalString(prev.BundleSoftExpiryAt, wire.BundleSoftExpiryAt) {
		sw.events.Publish(spec.EventBundleUpdated, spec.BundleUpdatedData{
			BundleSeq:          wire.BundleSeq,
			BundleSoftExpired:  wire.BundleSoftExpired,
			BundleSoftExpiryAt: wire.BundleSoftExpiryAt,
		})
	}
	if wire.LastError != "" && wire.LastError != prev.LastError {
		// wire.LastError is already reduced by localAPIError.
		sw.events.Publish(spec.EventError, spec.MessageData{Code: "agent_error", Message: wire.LastError})
	}
}

// statusKey is the comparison key of a wire status: everything but the fields
// that change with time alone.
func statusKey(r spec.StatusReport) string {
	r.UpdatedAt = nil
	r.UptimeSeconds = 0
	b, err := json.Marshal(r)
	if err != nil {
		return ""
	}
	return string(b)
}

func sameOptionalString(a, b *string) bool {
	if a == nil || b == nil {
		return a == b
	}
	return *a == *b
}

func newStatusWriter(stateDir, mode string, cfg *pathconf.File, bundleSeq uint64, log *slog.Logger) *statusWriter {
	now := time.Now().UTC()
	sw := &statusWriter{
		path: statusFilePath(stateDir),
		log:  log,
		now:  func() time.Time { return time.Now().UTC() },
		rep: statusReport{
			State:     statusStarting,
			Mode:      mode,
			PID:       os.Getpid(),
			Running:   true,
			StartedAt: now,
			UpdatedAt: now,
			BundleSeq: bundleSeq,
		},
		paths: extractStatusPaths(cfg),
	}
	sw.writeLocked()
	return sw
}

func extractStatusPaths(cfg *pathconf.File) map[path.PathID]statusPathMeta {
	if cfg == nil {
		return map[path.PathID]statusPathMeta{}
	}
	out := make(map[path.PathID]statusPathMeta, len(cfg.Paths))
	for _, p := range cfg.Paths {
		exit := p.Exit
		if exit == p.Entry {
			exit = ""
		}
		out[p.ID] = statusPathMeta{
			entry:     p.Entry,
			exit:      exit,
			transport: p.Transport,
		}
	}
	return out
}

func (sw *statusWriter) setAgent(a *agent.Agent) {
	if sw == nil {
		return
	}
	sw.mu.Lock()
	sw.agent = a
	sw.mu.Unlock()
}

func (sw *statusWriter) setConfig(cfg *pathconf.File, bundleSeq uint64) {
	if sw == nil {
		return
	}
	sw.mu.Lock()
	sw.paths = extractStatusPaths(cfg)
	if bundleSeq > 0 {
		sw.rep.BundleSeq = bundleSeq
	}
	a := sw.agent
	sw.mu.Unlock()
	if a != nil {
		sw.updateFromAgent(a)
	}
}

func (sw *statusWriter) setBundleMeta(seq uint64, softExpiryAt time.Time) {
	if sw == nil {
		return
	}
	sw.mu.Lock()
	if seq > 0 {
		sw.rep.BundleSeq = seq
	}
	if !softExpiryAt.Equal(sw.rep.BundleSoftExpiryAt) {
		sw.rep.BundleSoftExpiryAt = softExpiryAt.UTC()
		sw.softExpiryWarned = false
	}
	now := sw.now()
	sw.rep.UpdatedAt = now
	warnSeq, warnAt := sw.checkSoftExpiryLocked(now)
	sw.writeLocked()
	sw.mu.Unlock()
	sw.emitSoftExpiryWarn(warnSeq, warnAt)
}

func (sw *statusWriter) setState(state string) {
	if sw == nil {
		return
	}
	sw.mu.Lock()
	sw.rep.State = state
	sw.rep.UpdatedAt = sw.now()
	warnSeq, warnAt := sw.updateUptimeLocked(sw.rep.UpdatedAt)
	sw.writeLocked()
	sw.mu.Unlock()
	sw.emitSoftExpiryWarn(warnSeq, warnAt)
}

func (sw *statusWriter) setError(msg string) {
	if sw == nil {
		return
	}
	sw.mu.Lock()
	sw.rep.LastError = sanitizeStatusError(msg)
	sw.rep.UpdatedAt = sw.now()
	warnSeq, warnAt := sw.updateUptimeLocked(sw.rep.UpdatedAt)
	sw.writeLocked()
	sw.mu.Unlock()
	sw.emitSoftExpiryWarn(warnSeq, warnAt)
}

func (sw *statusWriter) clearErrorPrefix(prefix string) {
	if sw == nil || prefix == "" {
		return
	}
	sw.mu.Lock()
	if !strings.HasPrefix(sw.rep.LastError, prefix) {
		sw.mu.Unlock()
		return
	}
	sw.rep.LastError = ""
	sw.rep.UpdatedAt = sw.now()
	warnSeq, warnAt := sw.updateUptimeLocked(sw.rep.UpdatedAt)
	sw.writeLocked()
	sw.mu.Unlock()
	sw.emitSoftExpiryWarn(warnSeq, warnAt)
}

func (sw *statusWriter) noteTransition(t path.Transition) {
	if sw == nil || t.To != path.Failed {
		return
	}
	sw.mu.Lock()
	// Record only the path ID and reason code; never raw Transition.Detail,
	// which may contain an address from the underlying dial error.
	id := string(t.Path)
	if sw.rep.PathID == "" || id == sw.rep.PathID || id == sw.prevPathID {
		if id == sw.prevPathID {
			sw.prevPathID = ""
		}
		msg := fmt.Sprintf("path %s failed", t.Path)
		if t.Reason != "" {
			msg += ": " + string(t.Reason)
		}
		sw.rep.LastError = sanitizeStatusError(msg)
		sw.rep.UpdatedAt = sw.now()
		warnSeq, warnAt := sw.updateUptimeLocked(sw.rep.UpdatedAt)
		sw.writeLocked()
		sw.mu.Unlock()
		sw.emitSoftExpiryWarn(warnSeq, warnAt)
		return
	}
	sw.mu.Unlock()
}

func (sw *statusWriter) refresh() {
	if sw == nil {
		return
	}
	sw.mu.Lock()
	a := sw.agent
	sw.mu.Unlock()
	if a != nil {
		sw.updateFromAgent(a)
	}
}

func (sw *statusWriter) updateFromAgent(a *agent.Agent) {
	if sw == nil || a == nil {
		return
	}
	snap := a.Snapshot()
	primary := a.Primary("tcp")
	if primary == "" {
		primary = a.Primary("udp")
	}

	sw.mu.Lock()
	now := sw.now()
	sw.rep.UpdatedAt = now
	warnSeq, warnAt := sw.updateUptimeLocked(now)

	state, selected := deriveStatus(snap.Paths, primary)
	sw.rep.State = state
	nextPathID := ""
	if selected != nil {
		nextPathID = string(selected.Path)
	}
	if sw.rep.PathID != "" && sw.rep.PathID != nextPathID {
		sw.prevPathID = sw.rep.PathID
	}
	if selected == nil {
		sw.rep.PathID = ""
		sw.rep.Server = ""
		sw.rep.Exit = ""
		sw.rep.Transport = ""
		sw.rep.PathState = ""
	} else {
		sw.rep.PathID = nextPathID
		sw.rep.PathState = selected.State.String()
		if meta, ok := sw.paths[selected.Path]; ok {
			sw.rep.Server = meta.entry
			sw.rep.Exit = meta.exit
			sw.rep.Transport = meta.transport
		} else {
			sw.rep.Server = ""
			sw.rep.Exit = ""
			sw.rep.Transport = ""
		}
	}
	sw.writeLocked()
	sw.mu.Unlock()
	sw.emitSoftExpiryWarn(warnSeq, warnAt)
}

// deriveStatus maps kernel path info and primary selection to a coarse
// connection state and the selected path info (if any).
func deriveStatus(infos []path.Info, primary path.PathID) (string, *path.Info) {
	if len(infos) == 0 {
		return statusNoPath, nil
	}
	byID := make(map[path.PathID]*path.Info, len(infos))
	for i := range infos {
		byID[infos[i].Path] = &infos[i]
	}
	if p := byID[primary]; p != nil {
		switch p.State {
		case path.Healthy:
			if p.Verified {
				return statusConnected, p
			}
			return statusConnecting, p
		case path.Suspect, path.Recovering:
			return statusDegraded, p
		case path.Failed:
			// Fall through to inspect remaining candidates.
		}
	}
	var best *path.Info
	for i := range infos {
		in := &infos[i]
		if in.State == path.Failed {
			continue
		}
		if best == nil ||
			(in.Verified && !best.Verified) ||
			(in.Verified == best.Verified && in.State == path.Healthy && best.State != path.Healthy) {
			best = in
		}
	}
	if best == nil {
		return statusNoPath, byID[primary]
	}
	if best.State == path.Suspect || best.State == path.Recovering {
		return statusDegraded, best
	}
	return statusConnecting, best
}

func (sw *statusWriter) snapshot() statusReport {
	if sw == nil {
		return statusReport{State: statusStopped}
	}
	sw.mu.Lock()
	rep := sw.rep
	now := sw.now()
	sw.mu.Unlock()
	if rep.State == "" {
		rep.State = statusStopped
	}
	if rep.Running && !rep.StartedAt.IsZero() {
		sec := int64(now.Sub(rep.StartedAt).Seconds())
		if sec < 0 {
			sec = 0
		}
		rep.UptimeSeconds = sec
	} else if !rep.Running {
		rep.UptimeSeconds = 0
	}
	applySoftExpiry(&rep, now)
	return rep
}

func (r statusReport) toLocalAPI() spec.StatusReport {
	formatTime := func(t time.Time) *string {
		if t.IsZero() {
			return nil
		}
		s := t.UTC().Format(time.RFC3339)
		return &s
	}
	state := r.State
	if state == "" {
		state = statusStopped
	}
	minV := spec.MinProtocolVersion
	maxV := spec.MaxProtocolVersion
	return spec.StatusReport{
		State:              state,
		Mode:               r.Mode,
		PID:                r.PID,
		Running:            r.Running,
		StartedAt:          formatTime(r.StartedAt),
		UpdatedAt:          formatTime(r.UpdatedAt),
		UptimeSeconds:      r.UptimeSeconds,
		PathID:             r.PathID,
		Server:             r.Server,
		Exit:               r.Exit,
		Transport:          r.Transport,
		PathState:          r.PathState,
		LastError:          localAPIError(r.LastError),
		BundleSeq:          r.BundleSeq,
		BundleSoftExpired:  r.BundleSoftExpired,
		BundleSoftExpiryAt: formatTime(r.BundleSoftExpiryAt),
		Warning:            r.Warning,
		APIMin:             &minV,
		APIMax:             &maxV,
	}
}

// Messages of the status file that are built from logical identifiers and
// reason codes only, and so may cross the local API as they are.
var localAPISafeError = regexp.MustCompile(
	`^(path [A-Za-z0-9._@:/-]+ failed(: [A-Za-z0-9_ -]+)?|bundle seq [0-9]+ grants this device no entry)$`)

// localAPIError reduces a status error for the local API (ADR-0039 §10). The
// status file and the log keep the full text, which can carry host names,
// private paths or dial details that no pattern can redact reliably.
func localAPIError(msg string) string {
	switch {
	case msg == "" || localAPISafeError.MatchString(msg):
		return msg
	case strings.HasPrefix(msg, geoReloadErrorPrefix):
		return "geo-split reload failed; see the agent log"
	case strings.HasPrefix(msg, recoverErrorPrefix):
		return "network recovery failed; see the agent log"
	case strings.HasPrefix(msg, "bundle update: "):
		return "bundle update failed; see the agent log"
	case strings.HasPrefix(msg, connectErrorPrefix):
		return "connect failed; see the agent log"
	default:
		return "agent error; see the agent log"
	}
}

// disconnected records that the session is gone while the process stays. A
// non-empty lastErr says why a `connect` did not bring a new one up.
func (sw *statusWriter) disconnected(lastErr string) {
	if sw == nil {
		return
	}
	sw.mu.Lock()
	defer sw.mu.Unlock()
	sw.agent = nil
	sw.paths = extractStatusPaths(nil)
	sw.prevPathID = ""
	sw.rep.State = statusStopped
	if lastErr != "" {
		sw.rep.State = statusError
	}
	sw.rep.Running = false
	sw.rep.StartedAt = time.Time{}
	sw.rep.UptimeSeconds = 0
	sw.rep.PathID, sw.rep.Server, sw.rep.Exit, sw.rep.Transport, sw.rep.PathState = "", "", "", "", ""
	sw.rep.LastError = sanitizeStatusError(lastErr)
	sw.rep.UpdatedAt = sw.now()
	sw.writeLocked()
}

// connecting records that a new session is coming up.
func (sw *statusWriter) connecting() {
	if sw == nil {
		return
	}
	sw.mu.Lock()
	defer sw.mu.Unlock()
	sw.rep.State = statusStarting
	sw.rep.Running = true
	sw.rep.StartedAt = sw.now()
	sw.rep.UpdatedAt = sw.rep.StartedAt
	sw.rep.LastError = ""
	sw.writeLocked()
}

func (sw *statusWriter) finish(err error) {
	if sw == nil {
		return
	}
	sw.mu.Lock()
	sw.rep.Running = false
	sw.rep.UptimeSeconds = 0
	sw.rep.UpdatedAt = sw.now()
	if err != nil {
		sw.rep.State = statusError
		sw.rep.LastError = sanitizeStatusError(err.Error())
	} else {
		sw.rep.State = statusStopped
	}
	sw.writeLocked()
	sw.mu.Unlock()
}

func (sw *statusWriter) updateUptimeLocked(now time.Time) (uint64, time.Time) {
	if !sw.rep.Running || sw.rep.StartedAt.IsZero() {
		sw.rep.UptimeSeconds = 0
	} else {
		sec := int64(now.Sub(sw.rep.StartedAt).Seconds())
		if sec < 0 {
			sec = 0
		}
		sw.rep.UptimeSeconds = sec
	}
	return sw.checkSoftExpiryLocked(now)
}

func (sw *statusWriter) checkSoftExpiryLocked(now time.Time) (uint64, time.Time) {
	applySoftExpiry(&sw.rep, now)
	if sw.rep.BundleSoftExpired && !sw.softExpiryWarned {
		sw.softExpiryWarned = true
		return sw.rep.BundleSeq, sw.rep.BundleSoftExpiryAt
	}
	return 0, time.Time{}
}

func (sw *statusWriter) emitSoftExpiryWarn(seq uint64, softExpiryAt time.Time) {
	if softExpiryAt.IsZero() {
		return
	}
	if sw.log != nil {
		sw.log.Warn(softExpiryWarning, "seq", seq, "soft_expiry_at", softExpiryAt.UTC().Format(time.RFC3339))
	}
	sw.mu.Lock()
	events := sw.events
	sw.mu.Unlock()
	if events != nil {
		events.Publish(spec.EventWarning, spec.MessageData{Code: "bundle_soft_expired", Message: softExpiryWarning})
	}
}

func (sw *statusWriter) writeLocked() {
	b, err := json.MarshalIndent(sw.rep, "", "  ")
	if err != nil {
		if sw.log != nil {
			sw.log.Warn("status", "err", err.Error())
		}
		return
	}
	if err := writeStatusAtomic(sw.path, b); err != nil && sw.log != nil {
		sw.log.Warn("status", "err", err.Error())
	}
	sw.publishLocked(sw.now())
}

// statusRetryDelays bounds how long status.json reads and atomic replaces
// wait when Windows transiently reports a sharing or delete-pending error.
var statusRetryDelays = []time.Duration{
	5 * time.Millisecond,
	10 * time.Millisecond,
	20 * time.Millisecond,
	25 * time.Millisecond,
	25 * time.Millisecond,
	25 * time.Millisecond,
	25 * time.Millisecond,
	25 * time.Millisecond,
}

func retryStatusIO[T any](op func() (T, error), retryable func(error) bool, sleep func(time.Duration)) (T, error) {
	var zero T
	for i := 0; ; i++ {
		v, err := op()
		if err == nil || !retryable(err) || i >= len(statusRetryDelays) {
			if err != nil {
				return zero, err
			}
			return v, nil
		}
		sleep(statusRetryDelays[i])
	}
}

func writeStatusAtomic(name string, data []byte) error {
	dir := filepath.Dir(name)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".status-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	_, err = retryStatusIO(func() (struct{}, error) {
		return struct{}{}, os.Rename(tmpName, name)
	}, isStatusRetryable, time.Sleep)
	if err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	return nil
}

func sanitizeStatusError(s string) string {
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	s = strings.ReplaceAll(s, "\t", " ")
	s = strings.TrimSpace(s)
	if len(s) > maxStatusErr {
		s = s[:maxStatusErr]
	}
	return s
}

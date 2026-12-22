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
	"strings"
	"sync"
	"time"

	"meshvpn.local/client/agent"
	"meshvpn.local/client/pathconf"
	"meshvpn.local/core/path"
)

const (
	statusFileName = "status.json"
	maxStatusErr   = 512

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
	State         string    `json:"state"`
	Mode          string    `json:"mode,omitempty"`
	PID           int       `json:"pid,omitempty"`
	Running       bool      `json:"running"`
	StartedAt     time.Time `json:"started_at,omitempty"`
	UpdatedAt     time.Time `json:"updated_at,omitempty"`
	UptimeSeconds int64     `json:"uptime_seconds"`
	PathID        string    `json:"path_id,omitempty"`
	Server        string    `json:"server"`
	Exit          string    `json:"exit,omitempty"`
	Transport     string    `json:"transport"`
	PathState     string    `json:"path_state,omitempty"`
	LastError     string    `json:"last_error"`
	BundleSeq     uint64    `json:"bundle_seq,omitempty"`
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
	rep, err := readStatus(resolveStateDir(*stateDir), time.Now().UTC(), processAlive)
	if err != nil {
		return err
	}
	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(rep)
	}
	formatStatus(stdout, rep)
	return nil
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
	if r.LastError != "" {
		_, _ = fmt.Fprintf(w, "last_error: %s\n", r.LastError)
	}
}

func readStatus(stateDir string, now time.Time, alive func(int) bool) (statusReport, error) {
	b, err := os.ReadFile(statusFilePath(stateDir)) //nolint:gosec // fixed name in state dir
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
	return rep, nil
}

// statusWriter maintains the running process's status.json atomically.
type statusWriter struct {
	path string
	log  *slog.Logger
	now  func() time.Time

	mu         sync.Mutex
	rep        statusReport
	prevPathID string
	paths      map[path.PathID]statusPathMeta
	agent      *agent.Agent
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

func (sw *statusWriter) setState(state string) {
	if sw == nil {
		return
	}
	sw.mu.Lock()
	sw.rep.State = state
	sw.rep.UpdatedAt = sw.now()
	sw.updateUptimeLocked(sw.rep.UpdatedAt)
	sw.writeLocked()
	sw.mu.Unlock()
}

func (sw *statusWriter) setError(msg string) {
	if sw == nil {
		return
	}
	sw.mu.Lock()
	sw.rep.LastError = sanitizeStatusError(msg)
	sw.rep.UpdatedAt = sw.now()
	sw.updateUptimeLocked(sw.rep.UpdatedAt)
	sw.writeLocked()
	sw.mu.Unlock()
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
		sw.updateUptimeLocked(sw.rep.UpdatedAt)
		sw.writeLocked()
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
	defer sw.mu.Unlock()
	now := sw.now()
	sw.rep.UpdatedAt = now
	sw.updateUptimeLocked(now)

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

func (sw *statusWriter) updateUptimeLocked(now time.Time) {
	if !sw.rep.Running || sw.rep.StartedAt.IsZero() {
		sw.rep.UptimeSeconds = 0
		return
	}
	sec := int64(now.Sub(sw.rep.StartedAt).Seconds())
	if sec < 0 {
		sec = 0
	}
	sw.rep.UptimeSeconds = sec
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
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmp.Name())
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmp.Name())
		return err
	}
	return os.Rename(tmp.Name(), name)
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

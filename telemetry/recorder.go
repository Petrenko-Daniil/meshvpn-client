package telemetry

import (
	crand "crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Config configures a Recorder.
type Config struct {
	// Dir is the directory holding the segment ring; defaults to DefaultDir().
	Dir string
	// MaxFiles bounds the number of segment files kept; defaults to DefaultMaxFiles (8).
	MaxFiles int
	// MaxFileBytes bounds each segment file in bytes; defaults to DefaultMaxFileBytes (4 MiB).
	MaxFileBytes int64
	// Clock provides wall and monotonic timestamps; defaults to NewSystemClock().
	Clock Clock
	// Rand generates the 128-bit session_id; defaults to crypto/rand.Reader.
	Rand io.Reader
	// ProcID overrides os.Getpid() for tests.
	ProcID int
	// SessionID overrides random generation when non-empty.
	SessionID string
}

// Recorder appends JSONL records to a size-bounded ring of segment files.
// All methods are safe for concurrent use.
type Recorder struct {
	dir          string
	maxFiles     int
	maxFileBytes int64
	clock        Clock
	procID       int
	sessionID    string

	mu      sync.Mutex
	file    *os.File
	curIdx  int
	curSize int64
	seq     uint64
	lastTS  time.Time
	closed  bool
}

// NewSessionID generates a 128-bit random lowercase hex session identifier.
func NewSessionID(r io.Reader) (string, error) {
	if r == nil {
		r = crand.Reader
	}
	var buf [16]byte
	if _, err := io.ReadFull(r, buf[:]); err != nil {
		return "", fmt.Errorf("telemetry: session_id: %w", err)
	}
	return hex.EncodeToString(buf[:]), nil
}

// Open creates (if needed) and opens a Recorder over the segment ring in cfg.Dir.
func Open(cfg Config) (*Recorder, error) {
	if cfg.Dir == "" {
		cfg.Dir = DefaultDir()
	}
	if cfg.MaxFiles <= 0 {
		cfg.MaxFiles = DefaultMaxFiles
	}
	if cfg.MaxFileBytes <= 0 {
		cfg.MaxFileBytes = DefaultMaxFileBytes
	}
	if cfg.Clock == nil {
		cfg.Clock = NewSystemClock()
	}
	if cfg.ProcID == 0 {
		cfg.ProcID = os.Getpid()
	}
	sid := cfg.SessionID
	if sid == "" {
		var err error
		sid, err = NewSessionID(cfg.Rand)
		if err != nil {
			return nil, err
		}
	}
	if err := os.MkdirAll(cfg.Dir, 0o700); err != nil {
		return nil, fmt.Errorf("telemetry: mkdir %s: %w", cfg.Dir, err)
	}

	rec := &Recorder{
		dir:          cfg.Dir,
		maxFiles:     cfg.MaxFiles,
		maxFileBytes: cfg.MaxFileBytes,
		clock:        cfg.Clock,
		procID:       cfg.ProcID,
		sessionID:    sid,
	}
	if err := rec.openActiveSegment(); err != nil {
		return nil, err
	}
	return rec, nil
}

// SessionID returns this recorder's 128-bit hex session identifier.
func (r *Recorder) SessionID() string { return r.sessionID }

// Dir returns the directory holding the ring files.
func (r *Recorder) Dir() string { return r.dir }

// Clock returns the recorder's Clock.
func (r *Recorder) Clock() Clock { return r.clock }

// Record writes one event record to the ring. It fills missing envelope fields
// (ts, seq, session_id, proc_id), rotates segments when MaxFileBytes would be
// exceeded, and fsyncs immediately on KindSessionDown.
func (r *Recorder) Record(ev Record) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return os.ErrClosed
	}

	ownSession := ev.SessionID == "" || ev.SessionID == r.sessionID
	if ev.SessionID == "" {
		ev.SessionID = r.sessionID
	}
	if ev.ProcID == 0 {
		ev.ProcID = r.procID
	}
	if ev.TS == "" {
		now := r.clock.Now().UTC()
		if ownSession && !r.lastTS.IsZero() && now.Before(r.lastTS) {
			now = r.lastTS
		}
		ev.TS = FormatTimestamp(now)
		if ownSession {
			r.lastTS = now
		}
	} else if ownSession {
		if t, err := ParseTimestamp(ev.TS); err == nil && t.After(r.lastTS) {
			r.lastTS = t
		}
	}
	if ev.Seq == 0 && ownSession {
		r.seq++
		ev.Seq = r.seq
	}

	b, err := json.Marshal(ev)
	if err != nil {
		return fmt.Errorf("telemetry: marshal %s: %w", ev.Kind, err)
	}
	b = append(b, '\n')

	if r.curSize > 0 && r.curSize+int64(len(b)) > r.maxFileBytes {
		if err := r.rotateLocked(); err != nil {
			return err
		}
	}
	n, err := r.file.Write(b)
	r.curSize += int64(n)
	if err != nil {
		return fmt.Errorf("telemetry: write: %w", err)
	}
	if ev.Kind == KindSessionDown {
		if err := r.file.Sync(); err != nil {
			return fmt.Errorf("telemetry: fsync: %w", err)
		}
	}
	return nil
}

// RecoverPreviousSession checks whether the most recent session in the ring
// ended without session.down. If so, it appends session.down{reason:"crash-recovered"}
// for that previous session (fsynced) and returns recovered=true.
func (r *Recorder) RecoverPreviousSession() (recovered bool, prevSessionID string, err error) {
	last, ok, err := LastSessionInfo(r.dir)
	if err != nil || !ok || last.Closed || last.SessionID == r.sessionID {
		return false, "", err
	}
	err = r.Record(Record{
		SessionID: last.SessionID,
		Seq:       last.LastSeq + 1,
		Kind:      KindSessionDown,
		Reason:    DownCrashRecovered,
	})
	if err != nil {
		return false, "", err
	}
	return true, last.SessionID, nil
}

// RecordSessionUp writes the initial session.up event.
func (r *Recorder) RecordSessionUp(mode string, paths []string) error {
	return r.Record(Record{
		Kind:    KindSessionUp,
		V:       SchemaVersion,
		Mode:    mode,
		UpPaths: append([]string(nil), paths...),
	})
}

// RecordSessionDown writes session.down and fsyncs the active segment.
func (r *Recorder) RecordSessionDown(reason, detail string) error {
	return r.Record(Record{
		Kind:   KindSessionDown,
		Reason: reason,
		Detail: detail,
	})
}

// RecordSleep writes host.sleep (at sleep onset, clamped >= last recorded ts)
// followed by host.resume (at wake time).
func (r *Recorder) RecordSleep(ev SleepEvent) error {
	r.mu.Lock()
	start := ev.Start.UTC()
	if !r.lastTS.IsZero() && start.Before(r.lastTS) {
		start = r.lastTS
	}
	r.mu.Unlock()

	if err := r.Record(Record{
		TS:    FormatTimestamp(start),
		Kind:  KindHostSleep,
		GapMs: ev.Gap.Milliseconds(),
	}); err != nil {
		return err
	}
	return r.Record(Record{
		TS:      FormatTimestamp(ev.End.UTC()),
		Kind:    KindHostResume,
		SleptMs: ev.WallDelta.Milliseconds(),
		MonoMs:  ev.MonoDelta.Milliseconds(),
	})
}

// RecordNetChange writes a net.change event.
func (r *Recorder) RecordNetChange(state NetState) error {
	hasDef := state.HasDefaultRoute
	iface := state.Iface
	if !hasDef {
		iface = ""
	}
	return r.Record(Record{
		Kind:            KindNetChange,
		Iface:           iface,
		HasDefaultRoute: &hasDef,
	})
}

// RecordDropped writes a recorder.dropped event when dropped > 0.
func (r *Recorder) RecordDropped(n uint64, source string) error {
	if n == 0 {
		return nil
	}
	if source == "" {
		source = "kernel_trace"
	}
	return r.Record(Record{
		Kind:   KindRecorderDropped,
		N:      n,
		Source: source,
	})
}

// Sync fsyncs the active segment file.
func (r *Recorder) Sync() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed || r.file == nil {
		return nil
	}
	return r.file.Sync()
}

// Close fsyncs and closes the active segment file. Idempotent.
func (r *Recorder) Close() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return nil
	}
	r.closed = true
	if r.file == nil {
		return nil
	}
	syncErr := r.file.Sync()
	closeErr := r.file.Close()
	r.file = nil
	if syncErr != nil {
		return syncErr
	}
	return closeErr
}

// RecordExternalDown records a session.down event from a separate CLI process
// (such as `meshvpn down`). If the latest session in cfg.Dir is still open,
// the down marker attaches to that session_id with seq = lastSeq + 1.
func RecordExternalDown(cfg Config, reason, detail string) error {
	if cfg.Dir == "" {
		cfg.Dir = DefaultDir()
	}
	last, ok, err := LastSessionInfo(cfg.Dir)
	if err != nil {
		return err
	}
	rec, err := Open(cfg)
	if err != nil {
		return err
	}
	defer func() { _ = rec.Close() }()

	ev := Record{
		Kind:   KindSessionDown,
		Reason: reason,
		Detail: detail,
	}
	if ok && !last.Closed {
		ev.SessionID = last.SessionID
		ev.Seq = last.LastSeq + 1
	}
	return rec.Record(ev)
}

func (r *Recorder) openActiveSegment() error {
	segs, err := listSegments(r.dir)
	if err != nil {
		return err
	}
	if len(segs) == 0 {
		return r.openSegmentLocked(1)
	}
	last := segs[len(segs)-1]
	info, err := os.Stat(last.path)
	if err != nil {
		return err
	}
	if info.Size() >= r.maxFileBytes {
		if err := r.openSegmentLocked(last.index + 1); err != nil {
			return err
		}
		return r.pruneLocked()
	}
	f, err := os.OpenFile(last.path, os.O_RDWR|os.O_APPEND, 0o600) //nolint:gosec // segment path from validated ring dir
	if err != nil {
		return err
	}
	size := info.Size()
	// If a prior crash left a torn line without trailing LF, isolate it with a
	// newline so the next valid JSONL record starts cleanly on its own line.
	if size > 0 {
		var tail [1]byte
		if _, err := f.ReadAt(tail[:], size-1); err == nil && tail[0] != '\n' {
			if n, werr := f.Write([]byte{'\n'}); werr == nil {
				size += int64(n)
			}
		}
	}
	r.file = f
	r.curIdx = last.index
	r.curSize = size
	return r.pruneLocked()
}

func (r *Recorder) openSegmentLocked(idx int) error {
	name := segmentName(idx)
	path := filepath.Join(r.dir, name)
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600) //nolint:gosec // controlled segment filename
	if err != nil {
		return fmt.Errorf("telemetry: open %s: %w", path, err)
	}
	r.file = f
	r.curIdx = idx
	r.curSize = 0
	return nil
}

func (r *Recorder) rotateLocked() error {
	if r.file != nil {
		_ = r.file.Sync()
		_ = r.file.Close()
		r.file = nil
	}
	if err := r.openSegmentLocked(r.curIdx + 1); err != nil {
		return err
	}
	return r.pruneLocked()
}

func (r *Recorder) pruneLocked() error {
	segs, err := listSegments(r.dir)
	if err != nil {
		return err
	}
	for len(segs) > r.maxFiles {
		_ = os.Remove(segs[0].path)
		segs = segs[1:]
	}
	return nil
}

type segmentFile struct {
	index int
	path  string
}

func segmentName(idx int) string {
	return fmt.Sprintf("events-%06d.jsonl", idx)
}

func listSegments(dir string) ([]segmentFile, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("telemetry: readdir %s: %w", dir, err)
	}
	var segs []segmentFile
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		name := e.Name()
		if !strings.HasPrefix(name, "events-") || !strings.HasSuffix(name, ".jsonl") {
			continue
		}
		mid := strings.TrimSuffix(strings.TrimPrefix(name, "events-"), ".jsonl")
		idx, err := strconv.Atoi(mid)
		if err != nil || idx < 0 {
			continue
		}
		segs = append(segs, segmentFile{
			index: idx,
			path:  filepath.Join(dir, name),
		})
	}
	sort.Slice(segs, func(i, j int) bool { return segs[i].index < segs[j].index })
	return segs, nil
}

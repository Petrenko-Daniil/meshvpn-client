package telemetry

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"time"
)

// SessionTail summarizes the latest session currently present in a ring dir.
type SessionTail struct {
	SessionID  string
	LastSeq    uint64
	Closed     bool
	DownReason string
	LastTS     time.Time
}

// ReadStream reads JSONL records from r. Empty lines are ignored. Truncated or
// malformed lines (e.g. torn last line after SIGKILL) are skipped and counted
// in tornLines rather than failing the read.
func ReadStream(r io.Reader) (records []Record, tornLines int, err error) {
	br := bufio.NewReader(r)
	for {
		line, readErr := br.ReadBytes('\n')
		if readErr != nil && !errors.Is(readErr, io.EOF) {
			return records, tornLines, readErr
		}
		trimmed := bytes.TrimSpace(line)
		if len(trimmed) > 0 {
			rec, ok := parseLine(trimmed)
			if !ok {
				tornLines++
			} else {
				records = append(records, rec)
			}
		}
		if errors.Is(readErr, io.EOF) {
			break
		}
	}
	return records, tornLines, nil
}

func parseLine(line []byte) (Record, bool) {
	var rec Record
	if err := json.Unmarshal(line, &rec); err != nil {
		return Record{}, false
	}
	if rec.TS == "" || rec.SessionID == "" || rec.Kind == "" {
		return Record{}, false
	}
	t, err := ParseTimestamp(rec.TS)
	if err != nil {
		return Record{}, false
	}
	rec.parsedTS = t
	return rec, true
}

// ReadFile reads one JSONL segment file, tolerating torn lines.
func ReadFile(path string) ([]Record, int, error) {
	f, err := os.Open(path) //nolint:gosec // operator-selected or ring-enumerated file
	if err != nil {
		return nil, 0, err
	}
	defer func() { _ = f.Close() }()
	return ReadStream(f)
}

// ReadDir reads every segment file in dir in chronological segment order.
// A missing directory returns an empty slice and nil error.
func ReadDir(dir string) ([]Record, int, error) {
	segs, err := listSegments(dir)
	if err != nil {
		return nil, 0, err
	}
	var all []Record
	totalTorn := 0
	for _, seg := range segs {
		recs, torn, err := ReadFile(seg.path)
		if err != nil {
			return all, totalTorn, err
		}
		all = append(all, recs...)
		totalTorn += torn
	}
	return all, totalTorn, nil
}

// LastSessionInfo inspects the ring in dir and returns metadata about the
// latest session seen. ok is false if the ring is empty.
func LastSessionInfo(dir string) (tail SessionTail, ok bool, err error) {
	recs, _, err := ReadDir(dir)
	if err != nil || len(recs) == 0 {
		return SessionTail{}, false, err
	}
	lastSID := recs[len(recs)-1].SessionID
	tail = SessionTail{SessionID: lastSID}
	for _, r := range recs {
		if r.SessionID != lastSID {
			continue
		}
		if r.Seq > tail.LastSeq {
			tail.LastSeq = r.Seq
		}
		if t := r.Time(); t.After(tail.LastTS) {
			tail.LastTS = t
		}
		if r.Kind == KindSessionDown {
			tail.Closed = true
			tail.DownReason = r.Reason
		}
	}
	return tail, true, nil
}

// Package telemetry implements the local-only client flight recorder and
// timeline reader (spec/telemetry/README.md, v0-draft).
//
// Nothing recorded by this package is sent over the network. Records capture
// session, host, network-route, and path-engine state only; per-connection
// metadata, destination addresses, and raw entry IPs are never recorded.
package telemetry

import (
	"encoding/json"
	"strings"
	"time"

	"meshvpn.local/core/path"
)

// Format and storage defaults (spec/telemetry/README.md).
const (
	TimestampLayout         = "2006-01-02T15:04:05.000Z"
	SchemaVersion           = 1
	DefaultMaxFiles         = 8
	DefaultMaxFileBytes     = 4 << 20 // 4 MiB per segment (32 MiB total ring)
	DefaultSnapshotInterval = 60 * time.Second
	DefaultNetPollInterval  = 2 * time.Second
	DefaultSilenceThreshold = 150 * time.Second
)

// Record kinds (spec/telemetry/README.md §4).
const (
	KindSessionUp       = "session.up"
	KindSessionDown     = "session.down"
	KindHostSleep       = "host.sleep"
	KindHostResume      = "host.resume"
	KindNetChange       = "net.change"
	KindPathTransition  = "path.transition"
	KindPathSwitch      = "path.switch"
	KindPathProbe       = "path.probe"
	KindPathFreezeCheck = "path.freeze_check"
	KindPathCost        = "path.cost"
	KindPathSnapshot    = "path.snapshot"
	KindRecorderDropped = "recorder.dropped"
)

// Reasons for session.down records.
const (
	DownUser           = "user"
	DownSignal         = "signal"
	DownCrashRecovered = "crash-recovered"
)

// Gap classifications (spec/telemetry/README.md §5).
const (
	GapCrash   = "crash"
	GapUserOff = "user_off"
	GapSignal  = "signal"
	GapSleep   = "sleep"
	GapOffline = "offline"
	GapSilence = "silence"
)

// Record is one JSONL flight-recorder event. Unknown fields and unknown kinds
// are accepted on read for forward compatibility.
type Record struct {
	// Common envelope.
	TS        string `json:"ts"`
	Seq       uint64 `json:"seq"`
	SessionID string `json:"session_id"`
	ProcID    int    `json:"proc_id"`
	Kind      string `json:"kind"`
	PathID    string `json:"path_id,omitempty"`

	// session.up / session.down.
	V      int    `json:"v,omitempty"`
	Mode   string `json:"mode,omitempty"`
	Reason string `json:"reason,omitempty"`
	Detail string `json:"detail,omitempty"`

	// host.sleep / host.resume.
	GapMs   int64 `json:"gap_ms,omitempty"`
	SleptMs int64 `json:"slept_ms,omitempty"`
	MonoMs  int64 `json:"mono_ms,omitempty"`

	// net.change.
	Iface           string `json:"iface,omitempty"`
	HasDefaultRoute *bool  `json:"has_default_route,omitempty"`

	// path.transition / path.switch / path.probe / path.freeze_check / path.cost.
	Key   string             `json:"key,omitempty"`
	From  string             `json:"from,omitempty"`
	To    string             `json:"to,omitempty"`
	Phase string             `json:"phase,omitempty"`
	Num   map[string]float64 `json:"num,omitempty"`

	// recorder.dropped.
	N      uint64 `json:"n,omitempty"`
	Source string `json:"source,omitempty"`

	// Typed views of the polymorphic `paths` JSON field:
	// session.up uses UpPaths ([]string); path.snapshot uses SnapPaths ([]PathSnap).
	UpPaths   []string   `json:"-"`
	SnapPaths []PathSnap `json:"-"`

	// Parsed timestamp cached by the reader.
	parsedTS time.Time
}

type recordWire struct {
	TS              string             `json:"ts"`
	Seq             uint64             `json:"seq"`
	SessionID       string             `json:"session_id"`
	ProcID          int                `json:"proc_id"`
	Kind            string             `json:"kind"`
	PathID          string             `json:"path_id,omitempty"`
	V               int                `json:"v,omitempty"`
	Mode            string             `json:"mode,omitempty"`
	Reason          string             `json:"reason,omitempty"`
	Detail          string             `json:"detail,omitempty"`
	GapMs           int64              `json:"gap_ms,omitempty"`
	SleptMs         int64              `json:"slept_ms,omitempty"`
	MonoMs          int64              `json:"mono_ms,omitempty"`
	Iface           string             `json:"iface,omitempty"`
	HasDefaultRoute *bool              `json:"has_default_route,omitempty"`
	Key             string             `json:"key,omitempty"`
	From            string             `json:"from,omitempty"`
	To              string             `json:"to,omitempty"`
	Phase           string             `json:"phase,omitempty"`
	Num             map[string]float64 `json:"num,omitempty"`
	N               uint64             `json:"n,omitempty"`
	Source          string             `json:"source,omitempty"`
	Paths           json.RawMessage    `json:"paths,omitempty"`
}

// MarshalJSON encodes r in the wire JSONL format (spec/telemetry/README.md §3-4).
func (r Record) MarshalJSON() ([]byte, error) {
	w := recordWire{
		TS:              r.TS,
		Seq:             r.Seq,
		SessionID:       r.SessionID,
		ProcID:          r.ProcID,
		Kind:            r.Kind,
		PathID:          r.PathID,
		V:               r.V,
		Mode:            r.Mode,
		Reason:          r.Reason,
		Detail:          r.Detail,
		GapMs:           r.GapMs,
		SleptMs:         r.SleptMs,
		MonoMs:          r.MonoMs,
		Iface:           r.Iface,
		HasDefaultRoute: r.HasDefaultRoute,
		Key:             r.Key,
		From:            r.From,
		To:              r.To,
		Phase:           r.Phase,
		Num:             r.Num,
		N:               r.N,
		Source:          r.Source,
	}
	if len(r.SnapPaths) > 0 {
		b, err := json.Marshal(r.SnapPaths)
		if err != nil {
			return nil, err
		}
		w.Paths = b
	} else if len(r.UpPaths) > 0 {
		b, err := json.Marshal(r.UpPaths)
		if err != nil {
			return nil, err
		}
		w.Paths = b
	} else if r.Kind == KindPathSnapshot {
		w.Paths = json.RawMessage("[]")
	}
	return json.Marshal(w)
}

// UnmarshalJSON decodes a JSONL line into r, ignoring unknown fields.
func (r *Record) UnmarshalJSON(data []byte) error {
	var w recordWire
	if err := json.Unmarshal(data, &w); err != nil {
		return err
	}
	*r = Record{
		TS:              w.TS,
		Seq:             w.Seq,
		SessionID:       w.SessionID,
		ProcID:          w.ProcID,
		Kind:            w.Kind,
		PathID:          w.PathID,
		V:               w.V,
		Mode:            w.Mode,
		Reason:          w.Reason,
		Detail:          w.Detail,
		GapMs:           w.GapMs,
		SleptMs:         w.SleptMs,
		MonoMs:          w.MonoMs,
		Iface:           w.Iface,
		HasDefaultRoute: w.HasDefaultRoute,
		Key:             w.Key,
		From:            w.From,
		To:              w.To,
		Phase:           w.Phase,
		Num:             w.Num,
		N:               w.N,
		Source:          w.Source,
	}
	if len(w.Paths) > 0 && string(w.Paths) != "null" {
		switch w.Kind {
		case KindPathSnapshot:
			var snaps []PathSnap
			if err := json.Unmarshal(w.Paths, &snaps); err == nil {
				r.SnapPaths = snaps
			}
		case KindSessionUp:
			var ids []string
			if err := json.Unmarshal(w.Paths, &ids); err == nil {
				r.UpPaths = ids
			}
		}
	}
	return nil
}

// PathSnap is one path entry inside a path.snapshot record.
type PathSnap struct {
	ID       string `json:"id"`
	State    string `json:"state"`
	RTTMs    int64  `json:"rtt_ms,omitempty"`
	CostMs   int64  `json:"cost_ms,omitempty"`
	Conns    int    `json:"conns,omitempty"`
	Flaps    int    `json:"flaps,omitempty"`
	Verified bool   `json:"verified,omitempty"`
}

// FormatTimestamp formats t as RFC3339 UTC with millisecond precision.
func FormatTimestamp(t time.Time) string {
	return t.UTC().Format(TimestampLayout)
}

// ParseTimestamp parses a record's RFC3339 timestamp.
func ParseTimestamp(s string) (time.Time, error) {
	if t, err := time.Parse(TimestampLayout, s); err == nil {
		return t.UTC(), nil
	}
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		return time.Time{}, err
	}
	return t.UTC(), nil
}

// Time returns the parsed UTC timestamp of the record.
func (r Record) Time() time.Time {
	if !r.parsedTS.IsZero() {
		return r.parsedTS
	}
	t, _ := ParseTimestamp(r.TS)
	return t
}

// FromTraceRecord converts a core/path decision trace record into a telemetry
// Record. Unknown TraceKind values are preserved as "path." + string(kind).
func FromTraceRecord(tr path.TraceRecord) Record {
	r := Record{
		PathID: string(tr.Path),
		Reason: string(tr.Reason),
		Detail: tr.Detail,
		Num:    cloneNum(tr.Num),
	}
	if !tr.At.IsZero() {
		r.TS = FormatTimestamp(tr.At)
		r.parsedTS = tr.At.UTC()
	}
	switch tr.Kind {
	case path.TraceTransition:
		r.Kind = KindPathTransition
		from, to, rest := parseTransitionDetail(tr.Detail)
		r.From = from
		r.To = to
		r.Detail = rest
	case path.TraceSwitch:
		r.Kind = KindPathSwitch
		r.To = string(tr.Path)
		key, from, rest := parseSwitchDetail(tr.Detail)
		r.Key = key
		r.From = from
		r.Detail = rest
	case path.TraceProbeRequested:
		r.Kind = KindPathProbe
		r.Phase = "requested"
	case path.TraceProbeResult:
		r.Kind = KindPathProbe
		r.Phase = "result"
	case path.TraceFreezeCheck:
		r.Kind = KindPathFreezeCheck
	case path.TraceCost:
		r.Kind = KindPathCost
	default:
		r.Kind = "path." + string(tr.Kind)
	}
	return r
}

// SnapshotRecord builds a path.snapshot record from kernel path info.
func SnapshotRecord(infos []path.Info) Record {
	snaps := make([]PathSnap, 0, len(infos))
	for _, in := range infos {
		snaps = append(snaps, PathSnap{
			ID:       string(in.Path),
			State:    in.State.String(),
			RTTMs:    in.RTT.Milliseconds(),
			CostMs:   in.Cost.Milliseconds(),
			Conns:    in.Conns,
			Flaps:    in.Flaps,
			Verified: in.Verified,
		})
	}
	return Record{
		Kind:      KindPathSnapshot,
		SnapPaths: snaps,
	}
}

// parseTransitionDetail parses core/path's "<from>-><to> <detail>" format.
func parseTransitionDetail(detail string) (from, to, rest string) {
	head, tail, hasSpace := strings.Cut(detail, " ")
	f, t, ok := strings.Cut(head, "->")
	if !ok || f == "" || t == "" {
		return "", "", detail
	}
	if hasSpace {
		return f, t, strings.TrimSpace(tail)
	}
	return f, t, ""
}

// parseSwitchDetail parses core/path's "<key> from <from>" format.
func parseSwitchDetail(detail string) (key, from, rest string) {
	k, after, ok := strings.Cut(detail, " from ")
	if !ok || k == "" {
		return "", "", detail
	}
	return k, after, ""
}

func cloneNum(m map[string]float64) map[string]float64 {
	if len(m) == 0 {
		return nil
	}
	out := make(map[string]float64, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

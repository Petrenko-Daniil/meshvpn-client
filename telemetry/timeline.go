package telemetry

import (
	"fmt"
	"io"
	"slices"
	"sort"
	"strings"
	"time"
)

// AnalyzeOptions controls timeline filtering and gap classification.
type AnalyzeOptions struct {
	// Since restricts reported output to activity at or after Since.
	Since time.Time
	// SessionID filters to sessions matching this exact ID or prefix.
	SessionID string
	// At is the reference time for classifying a trailing gap after the last
	// session. Zero disables trailing-gap emission.
	At time.Time
	// SilenceThreshold is the unexplained intra-session/trailing silence limit;
	// defaults to DefaultSilenceThreshold (150 s).
	SilenceThreshold time.Duration
}

// Timeline is the structured summary of a flight-recorder trace.
type Timeline struct {
	Sessions     []SessionSummary        `json:"sessions"`
	Gaps         []Gap                   `json:"gaps"`
	Switches     []SwitchEvent           `json:"switches"`
	FreezeChecks []FreezeCheckEvent      `json:"freeze_checks"`
	Transitions  []TransitionEvent       `json:"transitions,omitempty"`
	TornLines    int                     `json:"torn_lines"`
	Dropped      uint64                  `json:"dropped"`
	Paths        map[string]*PathSummary `json:"paths"`
}

// SessionSummary summarizes one recorded client session.
type SessionSummary struct {
	SessionID string `json:"session_id"`
	Start     string `json:"start"`
	End       string `json:"end"`
	EndReason string `json:"end_reason"`
	Events    int    `json:"events"`
}

// Gap is a classified non-channel interruption (spec/telemetry/README.md §5).
type Gap struct {
	Kind      string `json:"kind"`
	Start     string `json:"start"`
	End       string `json:"end"`
	SessionID string `json:"session_id"`
}

// SwitchEvent is one recorded primary path switch.
type SwitchEvent struct {
	TS        string `json:"ts"`
	SessionID string `json:"session_id,omitempty"`
	Key       string `json:"key"`
	From      string `json:"from"`
	To        string `json:"to"`
	Reason    string `json:"reason"`
	seq       uint64
}

// FreezeCheckEvent is one recorded freeze suspicion check.
type FreezeCheckEvent struct {
	TS        string             `json:"ts"`
	SessionID string             `json:"session_id,omitempty"`
	PathID    string             `json:"path_id"`
	Reason    string             `json:"reason,omitempty"`
	Detail    string             `json:"detail,omitempty"`
	Num       map[string]float64 `json:"num,omitempty"`
	seq       uint64
}

// TransitionEvent is one recorded path state transition.
type TransitionEvent struct {
	TS        string `json:"ts"`
	SessionID string `json:"session_id,omitempty"`
	PathID    string `json:"path_id"`
	From      string `json:"from,omitempty"`
	To        string `json:"to"`
	Reason    string `json:"reason,omitempty"`
	Detail    string `json:"detail,omitempty"`
	seq       uint64
}

// PathSummary aggregates active (non-sleep) state durations and switches per path.
type PathSummary struct {
	HealthyMs    int64 `json:"healthy_ms"`
	SuspectMs    int64 `json:"suspect_ms"`
	FailedMs     int64 `json:"failed_ms"`
	RecoveringMs int64 `json:"recovering_ms"`
	SwitchesTo   int   `json:"switches_to"`
	SwitchesFrom int   `json:"switches_from"`
}

type interval struct {
	start, end int64 // unix milliseconds
}

func subtractIntervals(start, end int64, exclusions []interval) int64 {
	if end <= start {
		return 0
	}
	segs := []interval{{start: start, end: end}}
	for _, ex := range exclusions {
		if ex.end <= start || ex.start >= end {
			continue
		}
		var nxt []interval
		for _, s := range segs {
			if ex.end <= s.start || ex.start >= s.end {
				nxt = append(nxt, s)
				continue
			}
			if s.start < ex.start {
				nxt = append(nxt, interval{start: s.start, end: ex.start})
			}
			if ex.end < s.end {
				nxt = append(nxt, interval{start: ex.end, end: s.end})
			}
		}
		segs = nxt
	}
	var total int64
	for _, s := range segs {
		total += s.end - s.start
	}
	return total
}

type sessionGroup struct {
	id     string
	events []Record
}

// Analyze groups records into sessions, classifies gaps per spec/telemetry/README.md §5,
// extracts switches, freeze checks and transitions, and computes per-path summaries.
func Analyze(records []Record, tornLines int, opts AnalyzeOptions) *Timeline {
	threshold := opts.SilenceThreshold
	if threshold <= 0 {
		threshold = DefaultSilenceThreshold
	}
	thresholdMs := threshold.Milliseconds()

	var filtered []Record
	if opts.SessionID != "" {
		for _, r := range records {
			if r.SessionID == opts.SessionID || strings.HasPrefix(r.SessionID, opts.SessionID) {
				filtered = append(filtered, r)
			}
		}
	} else {
		filtered = records
	}

	var sessions []*sessionGroup
	bySID := map[string]*sessionGroup{}
	for _, ev := range filtered {
		g, ok := bySID[ev.SessionID]
		if !ok {
			g = &sessionGroup{id: ev.SessionID}
			bySID[ev.SessionID] = g
			sessions = append(sessions, g)
		}
		g.events = append(g.events, ev)
	}

	tl := &Timeline{
		Sessions:     []SessionSummary{},
		Gaps:         []Gap{},
		Switches:     []SwitchEvent{},
		FreezeChecks: []FreezeCheckEvent{},
		Transitions:  []TransitionEvent{},
		TornLines:    tornLines,
		Paths:        map[string]*PathSummary{},
	}

	ensurePath := func(pid string) *PathSummary {
		p, ok := tl.Paths[pid]
		if !ok {
			p = &PathSummary{}
			tl.Paths[pid] = p
		}
		return p
	}

	var hasAt bool
	var atMs int64
	if !opts.At.IsZero() {
		hasAt = true
		atMs = opts.At.UTC().UnixMilli()
	}

	var hasSince bool
	var sinceMs int64
	if !opts.Since.IsZero() {
		hasSince = true
		sinceMs = opts.Since.UTC().UnixMilli()
	}

	for idx, sess := range sessions {
		evs := sess.events
		sid := sess.id

		var hasNext bool
		var nextStartMs int64
		if idx+1 < len(sessions) {
			hasNext = true
			nextStartMs = sessions[idx+1].events[0].Time().UnixMilli()
		}

		startMs := evs[0].Time().UnixMilli()
		var downEv *Record
		lastLiveMs := startMs
		for i := range evs {
			ev := &evs[i]
			ts := ev.Time().UnixMilli()
			if ev.Kind == KindSessionDown {
				downEv = ev
				if ev.Reason != DownCrashRecovered {
					lastLiveMs = ts
				}
			} else {
				lastLiveMs = ts
			}
		}
		endMs := lastLiveMs
		if downEv != nil && downEv.Reason != DownCrashRecovered {
			endMs = downEv.Time().UnixMilli()
		}

		inSleep := false
		var sleepStartMs int64
		inOffline := false
		var offlineStartMs int64
		var sleepIntervals []interval
		hasPrevLive := false
		var prevLiveMs int64

		addGap := func(kind string, gStart, gEnd int64) {
			if hasSince && gEnd < sinceMs {
				return
			}
			tl.Gaps = append(tl.Gaps, Gap{
				Kind:      kind,
				Start:     FormatTimestamp(time.UnixMilli(gStart)),
				End:       FormatTimestamp(time.UnixMilli(gEnd)),
				SessionID: sid,
			})
		}

		// Pass 1: gaps, switches, freeze checks, transitions, drops.
		for i := range evs {
			ev := &evs[i]
			ts := ev.Time().UnixMilli()
			isCrashRec := ev.Kind == KindSessionDown && ev.Reason == DownCrashRecovered

			if hasPrevLive && !isCrashRec {
				if !inSleep && !inOffline && ev.Kind != KindHostResume && (ts-prevLiveMs) > thresholdMs {
					addGap(GapSilence, prevLiveMs, ts)
				}
			}

			switch ev.Kind {
			case KindHostSleep:
				if !inSleep {
					inSleep = true
					sleepStartMs = ts
				}
			case KindHostResume:
				if inSleep {
					sleepIntervals = append(sleepIntervals, interval{start: sleepStartMs, end: ts})
					addGap(GapSleep, sleepStartMs, ts)
					inSleep = false
				}
			case KindNetChange:
				hasDef := ev.HasDefaultRoute != nil && *ev.HasDefaultRoute
				if !hasDef && !inOffline {
					inOffline = true
					offlineStartMs = ts
				} else if hasDef && inOffline {
					addGap(GapOffline, offlineStartMs, ts)
					inOffline = false
				}
			case KindPathSwitch:
				if !hasSince || ts >= sinceMs {
					swTo := ev.To
					if swTo == "" {
						swTo = ev.PathID
					}
					tl.Switches = append(tl.Switches, SwitchEvent{
						TS:        ev.TS,
						SessionID: sid,
						Key:       ev.Key,
						From:      ev.From,
						To:        swTo,
						Reason:    ev.Reason,
						seq:       ev.Seq,
					})
					if swTo != "" {
						ensurePath(swTo).SwitchesTo++
					}
					if ev.From != "" {
						ensurePath(ev.From).SwitchesFrom++
					}
				}
			case KindPathFreezeCheck:
				if !hasSince || ts >= sinceMs {
					tl.FreezeChecks = append(tl.FreezeChecks, FreezeCheckEvent{
						TS:        ev.TS,
						SessionID: sid,
						PathID:    ev.PathID,
						Reason:    ev.Reason,
						Detail:    ev.Detail,
						Num:       cloneNum(ev.Num),
						seq:       ev.Seq,
					})
				}
			case KindPathTransition:
				if !hasSince || ts >= sinceMs {
					tl.Transitions = append(tl.Transitions, TransitionEvent{
						TS:        ev.TS,
						SessionID: sid,
						PathID:    ev.PathID,
						From:      ev.From,
						To:        ev.To,
						Reason:    ev.Reason,
						Detail:    ev.Detail,
						seq:       ev.Seq,
					})
				}
			case KindRecorderDropped:
				if !hasSince || ts >= sinceMs {
					tl.Dropped += ev.N
				}
			}

			if !isCrashRec {
				hasPrevLive = true
				prevLiveMs = ts
			}
		}

		if inOffline {
			addGap(GapOffline, offlineStartMs, lastLiveMs)
		}

		unclosedSleepHandled := false
		if hasNext {
			if downEv != nil {
				switch downEv.Reason {
				case DownUser:
					addGap(GapUserOff, endMs, nextStartMs)
				case DownSignal:
					addGap(GapSignal, endMs, nextStartMs)
				case DownCrashRecovered:
					addGap(GapCrash, lastLiveMs, nextStartMs)
				default:
					addGap(GapCrash, endMs, nextStartMs)
				}
			} else if inSleep {
				sleepIntervals = append(sleepIntervals, interval{start: sleepStartMs, end: nextStartMs})
				addGap(GapSleep, sleepStartMs, nextStartMs)
				unclosedSleepHandled = true
			} else {
				addGap(GapCrash, lastLiveMs, nextStartMs)
			}
		} else if hasAt && atMs > lastLiveMs {
			if downEv != nil {
				switch downEv.Reason {
				case DownUser:
					addGap(GapUserOff, endMs, atMs)
				case DownSignal:
					addGap(GapSignal, endMs, atMs)
				case DownCrashRecovered:
					addGap(GapCrash, lastLiveMs, atMs)
				default:
					addGap(GapCrash, endMs, atMs)
				}
			} else if (atMs - lastLiveMs) > thresholdMs {
				if inSleep {
					sleepIntervals = append(sleepIntervals, interval{start: sleepStartMs, end: atMs})
					addGap(GapSleep, sleepStartMs, atMs)
					unclosedSleepHandled = true
				} else {
					addGap(GapCrash, lastLiveMs, atMs)
				}
			}
		}

		if inSleep && !unclosedSleepHandled {
			sleepIntervals = append(sleepIntervals, interval{start: sleepStartMs, end: lastLiveMs})
			addGap(GapSleep, sleepStartMs, lastLiveMs)
		}

		// Pass 2: per-path state durations excluding sleep intervals.
		pState := map[string]string{}
		pSince := map[string]int64{}

		credit := func(pid, state string, t0, t1 int64) {
			if hasSince {
				if t1 <= sinceMs {
					return
				}
				if t0 < sinceMs {
					t0 = sinceMs
				}
			}
			ms := subtractIntervals(t0, t1, sleepIntervals)
			if ms <= 0 {
				return
			}
			p := ensurePath(pid)
			switch state {
			case "healthy":
				p.HealthyMs += ms
			case "suspect":
				p.SuspectMs += ms
			case "failed":
				p.FailedMs += ms
			case "recovering":
				p.RecoveringMs += ms
			}
		}

		sessionOverlapsSince := !hasSince || lastLiveMs >= sinceMs || endMs >= sinceMs
		if sessionOverlapsSince {
			for i := range evs {
				ev := &evs[i]
				ts := ev.Time().UnixMilli()
				switch ev.Kind {
				case KindSessionUp:
					for _, pid := range ev.UpPaths {
						if _, ok := pState[pid]; !ok {
							pState[pid] = "healthy"
							pSince[pid] = ts
							ensurePath(pid)
						}
					}
				case KindPathSnapshot:
					for _, snap := range ev.SnapPaths {
						cur, ok := pState[snap.ID]
						if !ok {
							pState[snap.ID] = snap.State
							pSince[snap.ID] = ts
							ensurePath(snap.ID)
						} else if cur != snap.State {
							credit(snap.ID, cur, pSince[snap.ID], ts)
							pState[snap.ID] = snap.State
							pSince[snap.ID] = ts
						}
					}
				case KindPathTransition:
					pid := ev.PathID
					if pid == "" {
						continue
					}
					cur, ok := pState[pid]
					if !ok {
						if ev.From != "" {
							pState[pid] = ev.From
							pSince[pid] = startMs
							cur = ev.From
						} else {
							pState[pid] = ev.To
							pSince[pid] = ts
							cur = ev.To
						}
						ensurePath(pid)
					}
					if ev.To != "" && cur != ev.To {
						credit(pid, cur, pSince[pid], ts)
						pState[pid] = ev.To
						pSince[pid] = ts
					}
				}
			}
			for pid, st := range pState {
				credit(pid, st, pSince[pid], lastLiveMs)
			}
		}

		endReason := "active"
		if downEv != nil {
			endReason = downEv.Reason
		} else if hasNext || (hasAt && (atMs-lastLiveMs) > thresholdMs) {
			if inSleep {
				endReason = GapSleep
			} else {
				endReason = GapCrash
			}
		}

		if sessionOverlapsSince {
			tl.Sessions = append(tl.Sessions, SessionSummary{
				SessionID: sid,
				Start:     FormatTimestamp(time.UnixMilli(startMs)),
				End:       FormatTimestamp(time.UnixMilli(endMs)),
				EndReason: endReason,
				Events:    len(evs),
			})
		}
	}

	sort.SliceStable(tl.Gaps, func(i, j int) bool {
		if tl.Gaps[i].Start != tl.Gaps[j].Start {
			return tl.Gaps[i].Start < tl.Gaps[j].Start
		}
		if tl.Gaps[i].End != tl.Gaps[j].End {
			return tl.Gaps[i].End < tl.Gaps[j].End
		}
		return tl.Gaps[i].Kind < tl.Gaps[j].Kind
	})

	return tl
}

// FormatTimeline renders tl as a compact, human-readable timeline.
func FormatTimeline(w io.Writer, tl *Timeline) {
	pf := func(format string, a ...any) { _, _ = fmt.Fprintf(w, format, a...) }

	if len(tl.Sessions) == 0 && len(tl.Gaps) == 0 {
		pf("meshvpn timeline: no events\n")
		return
	}

	extra := ""
	if tl.TornLines > 0 {
		extra += fmt.Sprintf(", torn=%d", tl.TornLines)
	}
	if tl.Dropped > 0 {
		extra += fmt.Sprintf(", dropped=%d", tl.Dropped)
	}
	pf("meshvpn timeline: %d session(s), %d gap(s), %d switch(es), %d freeze check(s)%s\n",
		len(tl.Sessions), len(tl.Gaps), len(tl.Switches), len(tl.FreezeChecks), extra)

	// Index intra-session items by session ID.
	type lineItem struct {
		ts   string
		seq  uint64
		text string
	}
	bySess := map[string][]lineItem{}
	var interGaps []Gap

	for _, sw := range tl.Switches {
		from := sw.From
		if from == "" {
			from = "(none)"
		}
		key := sw.Key
		if key == "" {
			key = "-"
		}
		bySess[sw.SessionID] = append(bySess[sw.SessionID], lineItem{
			ts:   sw.TS,
			seq:  sw.seq,
			text: fmt.Sprintf("switch        %-4s %s -> %s  reason=%s", key, from, sw.To, sw.Reason),
		})
	}
	for _, fc := range tl.FreezeChecks {
		numStr := formatNum(fc.Num)
		parts := []string{fmt.Sprintf("freeze_check  %-12s", fc.PathID)}
		if fc.Reason != "" {
			parts = append(parts, "reason="+fc.Reason)
		}
		if numStr != "" {
			parts = append(parts, numStr)
		}
		if fc.Detail != "" {
			parts = append(parts, fc.Detail)
		}
		bySess[fc.SessionID] = append(bySess[fc.SessionID], lineItem{
			ts:   fc.TS,
			seq:  fc.seq,
			text: strings.Join(parts, "  "),
		})
	}
	for _, tr := range tl.Transitions {
		from := tr.From
		if from == "" {
			from = "?"
		}
		parts := []string{fmt.Sprintf("transition    %-12s %s -> %s", tr.PathID, from, tr.To)}
		if tr.Reason != "" {
			parts = append(parts, "reason="+tr.Reason)
		}
		if tr.Detail != "" {
			parts = append(parts, tr.Detail)
		}
		bySess[tr.SessionID] = append(bySess[tr.SessionID], lineItem{
			ts:   tr.TS,
			seq:  tr.seq,
			text: strings.Join(parts, "  "),
		})
	}
	for _, g := range tl.Gaps {
		if g.Kind == GapSleep || g.Kind == GapOffline || g.Kind == GapSilence {
			bySess[g.SessionID] = append(bySess[g.SessionID], lineItem{
				ts:   g.Start,
				text: fmt.Sprintf("GAP [%-7s] %s .. %s (%s)", gapLabel(g.Kind), shortTime(g.Start), shortTime(g.End), gapDuration(g.Start, g.End)),
			})
		} else {
			interGaps = append(interGaps, g)
		}
	}

	gapIdx := 0
	for _, s := range tl.Sessions {
		for gapIdx < len(interGaps) && interGaps[gapIdx].Start < s.Start {
			g := interGaps[gapIdx]
			pf("\n--- GAP [%s] %s .. %s (%s) ---\n", gapLabel(g.Kind), shortTS(g.Start), shortTS(g.End), gapDuration(g.Start, g.End))
			gapIdx++
		}
		pf("\nSESSION %s (%s .. %s, %s, ended: %s, events: %d)\n",
			shortID(s.SessionID), shortTS(s.Start), shortTS(s.End), gapDuration(s.Start, s.End), s.EndReason, s.Events)
		items := bySess[s.SessionID]
		sort.SliceStable(items, func(i, j int) bool {
			if items[i].ts != items[j].ts {
				return items[i].ts < items[j].ts
			}
			return items[i].seq < items[j].seq
		})
		for _, it := range items {
			pf("  %s  %s\n", shortTime(it.ts), it.text)
		}
		for gapIdx < len(interGaps) && interGaps[gapIdx].SessionID == s.SessionID {
			g := interGaps[gapIdx]
			pf("\n--- GAP [%s] %s .. %s (%s) ---\n", gapLabel(g.Kind), shortTS(g.Start), shortTS(g.End), gapDuration(g.Start, g.End))
			gapIdx++
		}
	}
	for ; gapIdx < len(interGaps); gapIdx++ {
		g := interGaps[gapIdx]
		pf("\n--- GAP [%s] %s .. %s (%s) ---\n", gapLabel(g.Kind), shortTS(g.Start), shortTS(g.End), gapDuration(g.Start, g.End))
	}

	if len(tl.Paths) > 0 {
		pf("\nPATHS\n")
		ids := make([]string, 0, len(tl.Paths))
		for id := range tl.Paths {
			ids = append(ids, id)
		}
		slices.Sort(ids)
		for _, id := range ids {
			p := tl.Paths[id]
			pf("  %-18s healthy=%-7s suspect=%-6s failed=%-7s recovering=%-6s switches=+%d/-%d\n",
				id,
				fmtMs(p.HealthyMs),
				fmtMs(p.SuspectMs),
				fmtMs(p.FailedMs),
				fmtMs(p.RecoveringMs),
				p.SwitchesTo,
				p.SwitchesFrom,
			)
		}
	}
}

func gapLabel(kind string) string {
	switch kind {
	case GapCrash:
		return "CRASH"
	case GapUserOff:
		return "USER OFF"
	case GapSignal:
		return "SIGNAL"
	case GapSleep:
		return "SLEEP"
	case GapOffline:
		return "OFFLINE"
	case GapSilence:
		return "SILENCE"
	default:
		return strings.ToUpper(kind)
	}
}

func shortID(id string) string {
	if len(id) > 12 {
		return id[:12]
	}
	return id
}

func shortTS(ts string) string {
	t, err := ParseTimestamp(ts)
	if err != nil {
		return ts
	}
	return t.UTC().Format("2006-01-02 15:04:05Z")
}

func shortTime(ts string) string {
	t, err := ParseTimestamp(ts)
	if err != nil {
		return ts
	}
	return t.UTC().Format("15:04:05.000")
}

func gapDuration(start, end string) string {
	t0, err0 := ParseTimestamp(start)
	t1, err1 := ParseTimestamp(end)
	if err0 != nil || err1 != nil || t1.Before(t0) {
		return "0s"
	}
	return fmtDuration(t1.Sub(t0))
}

func fmtMs(ms int64) string {
	return fmtDuration(time.Duration(ms) * time.Millisecond)
}

func fmtDuration(d time.Duration) string {
	if d < time.Second {
		return d.Round(time.Millisecond).String()
	}
	return d.Round(time.Second).String()
}

func formatNum(m map[string]float64) string {
	if len(m) == 0 {
		return ""
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, fmt.Sprintf("%s=%g", k, m[k]))
	}
	return strings.Join(parts, " ")
}

package telemetry

import (
	"bytes"
	"compress/gzip"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"meshvpn.local/core/path"
)

type fakeClock struct {
	wall time.Time
	mono time.Duration
}

func (c *fakeClock) Now() time.Time      { return c.wall }
func (c *fakeClock) Mono() time.Duration { return c.mono }

func (c *fakeClock) advance(d time.Duration) {
	c.wall = c.wall.Add(d)
	c.mono += d
}

func (c *fakeClock) sleepWall(wallJump, monoStep time.Duration) {
	c.wall = c.wall.Add(wallJump)
	c.mono += monoStep
}

func TestRingRotationAndSizeBound(t *testing.T) {
	dir := t.TempDir()
	clk := &fakeClock{wall: time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)}
	const maxFiles = 3
	const maxFileBytes = 512

	rec, err := Open(Config{
		Dir:          dir,
		MaxFiles:     maxFiles,
		MaxFileBytes: maxFileBytes,
		Clock:        clk,
		ProcID:       42,
		SessionID:    "10000000000000000000000000000001",
	})
	if err != nil {
		t.Fatal(err)
	}
	for i := range 60 {
		clk.advance(time.Second)
		if err := rec.Record(Record{
			Kind:   KindPathCost,
			PathID: "p1",
			Detail: fmt.Sprintf("sample-%02d", i),
			Num:    map[string]float64{"cost_ms": float64(40 + i)},
		}); err != nil {
			t.Fatal(err)
		}
	}
	if err := rec.Close(); err != nil {
		t.Fatal(err)
	}

	segs, err := listSegments(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(segs) != maxFiles {
		t.Fatalf("segment count = %d, want %d", len(segs), maxFiles)
	}
	var totalBytes int64
	for _, s := range segs {
		fi, err := os.Stat(s.path)
		if err != nil {
			t.Fatal(err)
		}
		if fi.Size() > maxFileBytes {
			t.Errorf("segment %s size %d > max %d", s.path, fi.Size(), maxFileBytes)
		}
		totalBytes += fi.Size()
	}
	if totalBytes > maxFiles*maxFileBytes {
		t.Fatalf("total ring bytes %d > %d", totalBytes, maxFiles*maxFileBytes)
	}

	recs, torn, err := ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if torn != 0 {
		t.Fatalf("torn = %d, want 0", torn)
	}
	if len(recs) == 0 || len(recs) >= 60 {
		t.Fatalf("expected rotated subset of 60 records, got %d", len(recs))
	}
	// Remaining records must be strictly increasing in seq and end at seq 60.
	if recs[len(recs)-1].Seq != 60 {
		t.Fatalf("last seq = %d, want 60", recs[len(recs)-1].Seq)
	}
	for i := 1; i < len(recs); i++ {
		if recs[i].Seq != recs[i-1].Seq+1 {
			t.Fatalf("non-contiguous seq %d -> %d", recs[i-1].Seq, recs[i].Seq)
		}
	}
}

func TestTornLastLineRecoveryAndContinuation(t *testing.T) {
	dir := t.TempDir()
	clk := &fakeClock{wall: time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)}

	rec1, err := Open(Config{
		Dir:       dir,
		Clock:     clk,
		ProcID:    100,
		SessionID: "10000000000000000000000000000001",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := rec1.RecordSessionUp("tun", []string{"p1"}); err != nil {
		t.Fatal(err)
	}
	clk.advance(time.Minute)
	if err := rec1.Record(SnapshotRecord([]path.Info{{Path: "p1", State: path.Healthy, RTT: 40 * time.Millisecond, Cost: 40 * time.Millisecond}})); err != nil {
		t.Fatal(err)
	}
	if err := rec1.Close(); err != nil {
		t.Fatal(err)
	}

	// Simulate SIGKILL mid-write leaving a truncated line without LF.
	segPath := filepath.Join(dir, segmentName(1))
	f, err := os.OpenFile(segPath, os.O_WRONLY|os.O_APPEND, 0o600) //nolint:gosec // test temp file
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString(`{"ts":"2026-12-15T10:02:00.000Z","seq":3,"session_id":"100000`); err != nil {
		t.Fatal(err)
	}
	_ = f.Close()

	// Next process restarts, recovers prior unclosed session, and starts a new session.
	clk.advance(4 * time.Minute)
	rec2, err := Open(Config{
		Dir:       dir,
		Clock:     clk,
		ProcID:    200,
		SessionID: "10000000000000000000000000000002",
	})
	if err != nil {
		t.Fatal(err)
	}
	recovered, prevSID, err := rec2.RecoverPreviousSession()
	if err != nil {
		t.Fatal(err)
	}
	if !recovered || prevSID != "10000000000000000000000000000001" {
		t.Fatalf("RecoverPreviousSession = (%v, %q), want (true, S1)", recovered, prevSID)
	}
	if err := rec2.RecordSessionUp("tun", []string{"p1"}); err != nil {
		t.Fatal(err)
	}
	clk.advance(time.Minute)
	if err := rec2.RecordSessionDown(DownSignal, "SIGTERM"); err != nil {
		t.Fatal(err)
	}
	if err := rec2.Close(); err != nil {
		t.Fatal(err)
	}

	recs, torn, err := ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if torn != 1 {
		t.Fatalf("torn = %d, want 1", torn)
	}
	if len(recs) != 5 {
		t.Fatalf("got %d valid records, want 5", len(recs))
	}
	tl := Analyze(recs, torn, AnalyzeOptions{})
	if len(tl.Gaps) != 1 || tl.Gaps[0].Kind != GapCrash {
		t.Fatalf("gaps = %+v, want 1 crash gap", tl.Gaps)
	}
	if tl.Gaps[0].Start != "2026-12-15T10:01:00.000Z" || tl.Gaps[0].End != "2026-12-15T10:05:00.000Z" {
		t.Fatalf("crash gap bounds = %+v", tl.Gaps[0])
	}
}

func TestRecordExternalDown(t *testing.T) {
	dir := t.TempDir()
	clk := &fakeClock{wall: time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)}

	rec, err := Open(Config{
		Dir:       dir,
		Clock:     clk,
		ProcID:    100,
		SessionID: "10000000000000000000000000000001",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := rec.RecordSessionUp("tun", []string{"p1"}); err != nil {
		t.Fatal(err)
	}
	if err := rec.Close(); err != nil {
		t.Fatal(err)
	}

	clk.advance(2 * time.Minute)
	if err := RecordExternalDown(Config{Dir: dir, Clock: clk, ProcID: 101}, DownUser, "meshvpn down"); err != nil {
		t.Fatal(err)
	}

	recs, torn, err := ReadDir(dir)
	if err != nil || torn != 0 || len(recs) != 2 {
		t.Fatalf("recs=%d torn=%d err=%v", len(recs), torn, err)
	}
	if recs[1].Kind != KindSessionDown || recs[1].Reason != DownUser || recs[1].SessionID != "10000000000000000000000000000001" || recs[1].Seq != 2 {
		t.Fatalf("unexpected down record: %+v", recs[1])
	}
}

func TestSleepDetectionWithFakeClock(t *testing.T) {
	const tick = 150 * time.Millisecond
	det := NewSleepDetector(tick)
	clk := &fakeClock{wall: time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)}

	// Baseline reading.
	if _, slept := det.Check(clk.Now(), clk.Mono()); slept {
		t.Fatal("first check reported sleep")
	}
	// Normal tick: no sleep.
	clk.advance(tick)
	if _, slept := det.Check(clk.Now(), clk.Mono()); slept {
		t.Fatal("normal tick reported sleep")
	}
	// Slow tick / GC pause (10*tick, but both wall and mono advance equally): NOT sleep.
	clk.advance(10 * tick)
	if _, slept := det.Check(clk.Now(), clk.Mono()); slept {
		t.Fatal("slow tick with matching monotonic delta reported sleep")
	}
	// Backward NTP adjustment: NOT sleep.
	clk.wall = clk.wall.Add(-5 * time.Second)
	clk.mono += tick
	if _, slept := det.Check(clk.Now(), clk.Mono()); slept {
		t.Fatal("backward wall clock jump reported sleep")
	}
	// Genuine host sleep: wall jumps 15 minutes while monotonic advances 1 tick.
	sleepStart := clk.Now()
	clk.sleepWall(15*time.Minute, tick)
	ev, slept := det.Check(clk.Now(), clk.Mono())
	if !slept {
		t.Fatal("15m wall-vs-monotonic jump was not detected as sleep")
	}
	if !ev.Start.Equal(sleepStart) || !ev.End.Equal(clk.Now()) {
		t.Fatalf("sleep bounds = [%v, %v], want [%v, %v]", ev.Start, ev.End, sleepStart, clk.Now())
	}
	if ev.Gap != 15*time.Minute-tick {
		t.Fatalf("gap = %v, want %v", ev.Gap, 15*time.Minute-tick)
	}

	// Verify end-to-end recorder + timeline classification of detected sleep.
	dir := t.TempDir()
	rec, err := Open(Config{Dir: dir, Clock: clk, SessionID: "10000000000000000000000000000001"})
	if err != nil {
		t.Fatal(err)
	}
	if err := rec.Record(Record{TS: FormatTimestamp(sleepStart.Add(-time.Minute)), Kind: KindSessionUp, V: SchemaVersion, UpPaths: []string{"p1"}}); err != nil {
		t.Fatal(err)
	}
	if err := rec.RecordSleep(ev); err != nil {
		t.Fatal(err)
	}
	clk.advance(time.Minute)
	if err := rec.RecordSessionDown(DownSignal, "SIGTERM"); err != nil {
		t.Fatal(err)
	}
	_ = rec.Close()

	recs, torn, err := ReadDir(dir)
	if err != nil || torn != 0 {
		t.Fatalf("read: torn=%d err=%v", torn, err)
	}
	tl := Analyze(recs, torn, AnalyzeOptions{})
	if len(tl.Gaps) != 1 || tl.Gaps[0].Kind != GapSleep {
		t.Fatalf("gaps = %+v, want 1 sleep gap", tl.Gaps)
	}
}

func TestParseProcNetRouteAndNetMonitor(t *testing.T) {
	tableTwoDefaults := `Iface	Destination	Gateway	Flags	RefCnt	Use	Metric	Mask	MTU	Window	IRTT
mvtun0	00000000	00000000	0001	0	0	10	00000000	0	0	0
wlan0	00000000	0101A8C0	0003	0	0	600	00000000	0	0	0
eth0	00000000	0102A8C0	0003	0	0	100	00000000	0	0	0
eth0	0002A8C0	00000000	0001	0	0	100	00FFFFFF	0	0	0
`
	st, err := ParseProcNetRoute(strings.NewReader(tableTwoDefaults), "mvtun0")
	if err != nil {
		t.Fatal(err)
	}
	if !st.HasDefaultRoute || st.Iface != "eth0" {
		t.Fatalf("got %+v, want {Iface:eth0 HasDefaultRoute:true}", st)
	}

	tableNoDefault := `Iface	Destination	Gateway	Flags	RefCnt	Use	Metric	Mask	MTU	Window	IRTT
lo	00000000	00000000	0001	0	0	0	00000000	0	0	0
mvtun0	00000000	00000000	0001	0	0	10	00000000	0	0	0
wlan0	0001A8C0	00000000	0001	0	0	600	00FFFFFF	0	0	0
`
	st, err = ParseProcNetRoute(strings.NewReader(tableNoDefault), "mvtun0")
	if err != nil {
		t.Fatal(err)
	}
	if st.HasDefaultRoute || st.Iface != "" {
		t.Fatalf("got %+v, want offline", st)
	}

	seq := []NetState{
		{Iface: "wlan0", HasDefaultRoute: true},
		{Iface: "wlan0", HasDefaultRoute: true},
		{HasDefaultRoute: false},
		{Iface: "eth0", HasDefaultRoute: true},
	}
	idx := 0
	mon := NewNetMonitorWithFunc(func() (NetState, error) {
		s := seq[idx]
		idx++
		return s, nil
	})
	wantChanged := []bool{true, false, true, true}
	for i, wc := range wantChanged {
		got, ch, err := mon.Poll()
		if err != nil || ch != wc || got != seq[i] {
			t.Fatalf("poll %d: got (%+v, %v, %v), want (%+v, %v, nil)", i, got, ch, err, seq[i], wc)
		}
	}
}

func TestFromTraceRecordKnownAndUnknown(t *testing.T) {
	now := time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)

	tr := FromTraceRecord(path.TraceRecord{
		At:     now,
		Path:   "p1",
		Kind:   path.TraceTransition,
		Reason: path.ReasonStall,
		Detail: "healthy->suspect rx-gap 4s",
	})
	if tr.Kind != KindPathTransition || tr.From != "healthy" || tr.To != "suspect" || tr.Detail != "rx-gap 4s" {
		t.Fatalf("transition: %+v", tr)
	}

	sw := FromTraceRecord(path.TraceRecord{
		At:     now,
		Path:   "p2",
		Kind:   path.TraceSwitch,
		Reason: path.ReasonStall,
		Detail: "tcp from p1",
	})
	if sw.Kind != KindPathSwitch || sw.Key != "tcp" || sw.From != "p1" || sw.To != "p2" {
		t.Fatalf("switch: %+v", sw)
	}

	pr := FromTraceRecord(path.TraceRecord{
		At:     now,
		Path:   "p1",
		Kind:   path.TraceProbeResult,
		Reason: path.ReasonProbeFailed,
		Detail: "timeout",
		Num:    map[string]float64{"rtt_ms": 2000},
	})
	if pr.Kind != KindPathProbe || pr.Phase != "result" || pr.Num["rtt_ms"] != 2000 {
		t.Fatalf("probe: %+v", pr)
	}

	unk := FromTraceRecord(path.TraceRecord{
		At:     now,
		Path:   "p1",
		Kind:   path.TraceKind("mv78.slow_dial_eval"),
		Reason: path.ReasonDialSlow,
		Detail: "waited",
		Num:    map[string]float64{"waited_ms": 620},
	})
	if unk.Kind != "path.mv78.slow_dial_eval" || unk.Num["waited_ms"] != 620 {
		t.Fatalf("unknown kind: %+v", unk)
	}
}

func TestDefaultDirPrecedence(t *testing.T) {
	env := func(m map[string]string) func(string) string {
		return func(k string) string { return m[k] }
	}
	home := func() (string, error) { return "/home/alice", nil }

	if got := defaultDir(env(map[string]string{"STATE_DIRECTORY": "/var/lib/meshvpn:/extra"}), func() int { return 0 }, home); got != "/var/lib/meshvpn/telemetry" {
		t.Errorf("STATE_DIRECTORY: got %q", got)
	}
	if got := defaultDir(env(nil), func() int { return 0 }, home); got != "/var/lib/meshvpn/telemetry" {
		t.Errorf("root: got %q", got)
	}
	if got := defaultDir(env(map[string]string{"XDG_STATE_HOME": "/tmp/xdg"}), func() int { return 1000 }, home); got != "/tmp/xdg/meshvpn/telemetry" {
		t.Errorf("XDG_STATE_HOME: got %q", got)
	}
	if got := defaultDir(env(nil), func() int { return 1000 }, home); got != "/home/alice/.local/state/meshvpn/telemetry" {
		t.Errorf("HOME fallback: got %q", got)
	}
}

func gzipSize(b []byte) (int, error) {
	var buf bytes.Buffer
	gw := gzip.NewWriter(&buf)
	if _, err := gw.Write(b); err != nil {
		return 0, err
	}
	if err := gw.Close(); err != nil {
		return 0, err
	}
	return buf.Len(), nil
}

// TestBytesPerDayMeasurement measures synthetic daily telemetry volume (raw
// JSONL and gzip-compressed) for idle (3 and 6 paths, 6h active and 24h
// continuous) and degrading sessions.
func TestBytesPerDayMeasurement(t *testing.T) {
	measureIdle := func(numPaths, minutes int) (rawBytes, gzBytes int) {
		dir := t.TempDir()
		clk := &fakeClock{wall: time.Date(2026, 12, 15, 0, 0, 0, 0, time.UTC)}
		rec, err := Open(Config{
			Dir:          dir,
			MaxFiles:     16,
			MaxFileBytes: 16 << 20,
			Clock:        clk,
			ProcID:       4200,
			SessionID:    "10000000000000000000000000000001",
		})
		if err != nil {
			t.Fatal(err)
		}
		pathIDs := make([]string, numPaths)
		infos := make([]path.Info, numPaths)
		for i := range numPaths {
			id := fmt.Sprintf("entry%d-reality", i+1)
			pathIDs[i] = id
			infos[i] = path.Info{
				Path:     path.PathID(id),
				State:    path.Healthy,
				RTT:      time.Duration(38+i*7) * time.Millisecond,
				Cost:     time.Duration(38+i*7) * time.Millisecond,
				Verified: true,
			}
		}
		_ = rec.RecordSessionUp("tun", pathIDs)
		_ = rec.RecordNetChange(NetState{Iface: "wlan0", HasDefaultRoute: true})
		for m := range minutes {
			clk.advance(time.Minute)
			// Slight realistic RTT jitter (+/- 3 ms) so compression is realistic, not identical lines.
			for i := range infos {
				jitter := time.Duration((m+i)%7-3) * time.Millisecond
				infos[i].RTT = time.Duration(38+i*7)*time.Millisecond + jitter
				infos[i].Cost = infos[i].RTT
			}
			_ = rec.Record(SnapshotRecord(infos))
		}
		_ = rec.RecordSessionDown(DownSignal, "SIGTERM")
		_ = rec.Close()

		data, err := os.ReadFile(filepath.Join(dir, segmentName(1))) //nolint:gosec // test temp file
		if err != nil {
			t.Fatal(err)
		}
		gz, err := gzipSize(data)
		if err != nil {
			t.Fatal(err)
		}
		return len(data), gz
	}

	measureDegrading := func(numPaths, minutes, incidents int) (rawBytes, gzBytes int) {
		dir := t.TempDir()
		clk := &fakeClock{wall: time.Date(2026, 12, 15, 0, 0, 0, 0, time.UTC)}
		rec, err := Open(Config{
			Dir:          dir,
			MaxFiles:     16,
			MaxFileBytes: 16 << 20,
			Clock:        clk,
			ProcID:       4200,
			SessionID:    "10000000000000000000000000000002",
		})
		if err != nil {
			t.Fatal(err)
		}
		pathIDs := make([]string, numPaths)
		infos := make([]path.Info, numPaths)
		for i := range numPaths {
			id := fmt.Sprintf("entry%d-reality", i+1)
			pathIDs[i] = id
			infos[i] = path.Info{
				Path:     path.PathID(id),
				State:    path.Healthy,
				RTT:      time.Duration(40+i*8) * time.Millisecond,
				Cost:     time.Duration(40+i*8) * time.Millisecond,
				Verified: true,
			}
		}
		_ = rec.RecordSessionUp("tun", pathIDs)
		_ = rec.RecordNetChange(NetState{Iface: "wlan0", HasDefaultRoute: true})
		step := minutes / incidents
		for m := range minutes {
			clk.advance(time.Minute)
			if m > 0 && m%step == 0 {
				// Simulate a freeze + confirm probe + failover + recovery cycle (9 events).
				_ = rec.Record(Record{Kind: KindPathFreezeCheck, PathID: pathIDs[0], Reason: "rx-gap", Detail: "confirm deep probe", Num: map[string]float64{"gap_ms": 3200}})
				_ = rec.Record(Record{Kind: KindPathProbe, PathID: pathIDs[0], Phase: "requested", Reason: "rx-gap", Detail: "deep"})
				_ = rec.Record(Record{Kind: KindPathProbe, PathID: pathIDs[0], Phase: "result", Reason: "probe-failed", Detail: "timeout", Num: map[string]float64{"rtt_ms": 2000}})
				_ = rec.Record(Record{Kind: KindPathTransition, PathID: pathIDs[0], From: "healthy", To: "suspect", Reason: "stall", Detail: "deep probe failed"})
				_ = rec.Record(Record{Kind: KindPathTransition, PathID: pathIDs[0], From: "suspect", To: "failed", Reason: "stall", Detail: "freeze confirmed"})
				_ = rec.Record(Record{Kind: KindPathSwitch, PathID: pathIDs[1], Key: "tcp", From: pathIDs[0], To: pathIDs[1], Reason: "stall"})
				_ = rec.Record(Record{Kind: KindPathCost, PathID: pathIDs[1], Reason: "primary", Num: map[string]float64{"cost_ms": 52, "rtt_ms": 52}})
				_ = rec.Record(Record{Kind: KindPathTransition, PathID: pathIDs[0], From: "failed", To: "recovering", Reason: "recovering"})
				_ = rec.Record(Record{Kind: KindPathTransition, PathID: pathIDs[0], From: "recovering", To: "healthy", Reason: "recovered"})
				infos[0].Flaps++
			}
			for i := range infos {
				jitter := time.Duration((m+i)%9-4) * time.Millisecond
				infos[i].RTT = time.Duration(40+i*8)*time.Millisecond + jitter
				infos[i].Cost = infos[i].RTT
			}
			_ = rec.Record(SnapshotRecord(infos))
		}
		_ = rec.RecordSessionDown(DownSignal, "SIGTERM")
		_ = rec.Close()

		data, err := os.ReadFile(filepath.Join(dir, segmentName(1))) //nolint:gosec // test temp file
		if err != nil {
			t.Fatal(err)
		}
		gz, err := gzipSize(data)
		if err != nil {
			t.Fatal(err)
		}
		return len(data), gz
	}

	raw3h6, gz3h6 := measureIdle(3, 6*60)
	raw6h6, gz6h6 := measureIdle(6, 6*60)
	raw3h24, gz3h24 := measureIdle(3, 24*60)
	raw6h24, gz6h24 := measureIdle(6, 24*60)
	rawDeg, gzDeg := measureDegrading(4, 24*60, 24) // 24 degradation episodes/day (~216 extra events)

	t.Logf("idle 6h  (3 paths): raw=%d B (%.1f KiB), gzip=%d B (%.1f KiB)", raw3h6, float64(raw3h6)/1024, gz3h6, float64(gz3h6)/1024)
	t.Logf("idle 6h  (6 paths): raw=%d B (%.1f KiB), gzip=%d B (%.1f KiB)", raw6h6, float64(raw6h6)/1024, gz6h6, float64(gz6h6)/1024)
	t.Logf("idle 24h (3 paths): raw=%d B (%.1f KiB), gzip=%d B (%.1f KiB)", raw3h24, float64(raw3h24)/1024, gz3h24, float64(gz3h24)/1024)
	t.Logf("idle 24h (6 paths): raw=%d B (%.1f KiB), gzip=%d B (%.1f KiB)", raw6h24, float64(raw6h24)/1024, gz6h24, float64(gz6h24)/1024)
	t.Logf("degrading 24h (4 paths, 24 episodes): raw=%d B (%.1f KiB), gzip=%d B (%.1f KiB)", rawDeg, float64(rawDeg)/1024, gzDeg, float64(gzDeg)/1024)

	// Compressed daily idle telemetry (both 6h active and 24h continuous with 3-6 paths)
	// must stay within the <= ~25 KB/day target from the architecture review.
	if gz3h24 > 25*1024 {
		t.Errorf("idle 24h (3 paths) gzip = %d B, exceeds 25 KiB target", gz3h24)
	}
	if gz6h24 > 25*1024 {
		t.Errorf("idle 24h (6 paths) gzip = %d B, exceeds 25 KiB target", gz6h24)
	}
	// Raw 24h even on a degrading day must fit comfortably inside a single 4 MiB ring segment.
	if rawDeg > DefaultMaxFileBytes {
		t.Errorf("degrading 24h raw = %d B, exceeds single 4 MiB segment", rawDeg)
	}
}

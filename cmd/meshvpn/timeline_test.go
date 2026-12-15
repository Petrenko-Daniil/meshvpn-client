package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"meshvpn.local/client/telemetry"
	"meshvpn.local/core/path"
)

type testClock struct {
	wall time.Time
	mono time.Duration
}

func (c *testClock) Now() time.Time      { return c.wall }
func (c *testClock) Mono() time.Duration { return c.mono }

func (c *testClock) advance(d time.Duration) {
	c.wall = c.wall.Add(d)
	c.mono += d
}

func writeTimelineFixtureRing(t *testing.T) (dir string, now time.Time) {
	t.Helper()
	dir = t.TempDir()
	clk := &testClock{wall: time.Date(2026, 12, 15, 9, 0, 0, 0, time.UTC)}

	// Session 1: runs 09:00..09:02, then crashes (no session.down).
	r1, err := telemetry.Open(telemetry.Config{
		Dir:       dir,
		Clock:     clk,
		ProcID:    1001,
		SessionID: "11110000000000000000000000000001",
	})
	if err != nil {
		t.Fatal(err)
	}
	_ = r1.RecordSessionUp("tun", []string{"entry-a-reality", "entry-b-xhttp"})
	_ = r1.RecordNetChange(telemetry.NetState{Iface: "wlan0", HasDefaultRoute: true})
	_ = r1.Record(telemetry.Record{Kind: telemetry.KindPathSwitch, PathID: "entry-a-reality", Key: "tcp", To: "entry-a-reality", Reason: "primary"})
	clk.advance(time.Minute)
	_ = r1.Record(telemetry.SnapshotRecord([]path.Info{
		{Path: "entry-a-reality", State: path.Healthy, RTT: 42 * time.Millisecond, Cost: 42 * time.Millisecond, Verified: true},
		{Path: "entry-b-xhttp", State: path.Healthy, RTT: 68 * time.Millisecond, Cost: 68 * time.Millisecond, Verified: true},
	}))
	_ = r1.Close()

	// Session 2: starts 09:05 (after 4m crash), sleeps 10m, then degrades on entry-a-reality and switches to entry-b-xhttp, then stops on SIGTERM at 09:20.
	clk.advance(4 * time.Minute) // 09:05
	r2, err := telemetry.Open(telemetry.Config{
		Dir:       dir,
		Clock:     clk,
		ProcID:    1042,
		SessionID: "22220000000000000000000000000002",
	})
	if err != nil {
		t.Fatal(err)
	}
	_, _, _ = r2.RecoverPreviousSession()
	_ = r2.RecordSessionUp("tun", []string{"entry-a-reality", "entry-b-xhttp"})
	_ = r2.RecordNetChange(telemetry.NetState{Iface: "wlan0", HasDefaultRoute: true})
	_ = r2.Record(telemetry.Record{Kind: telemetry.KindPathSwitch, PathID: "entry-a-reality", Key: "tcp", To: "entry-a-reality", Reason: "primary"})
	clk.advance(time.Minute) // 09:06
	sleepStart := clk.Now()
	clk.wall = clk.wall.Add(10 * time.Minute) // 09:16
	clk.mono += 150 * time.Millisecond
	_ = r2.RecordSleep(telemetry.SleepEvent{Start: sleepStart, End: clk.Now(), Gap: 10*time.Minute - 150*time.Millisecond, WallDelta: 10 * time.Minute, MonoDelta: 150 * time.Millisecond})

	clk.advance(time.Minute) // 09:17
	_ = r2.Record(telemetry.Record{
		Kind:   telemetry.KindPathFreezeCheck,
		PathID: "entry-a-reality",
		Reason: "rx-gap",
		Detail: "confirm deep probe started",
		Num:    map[string]float64{"gap_ms": 3400},
	})
	clk.advance(2 * time.Second)
	_ = r2.Record(telemetry.Record{
		Kind:   telemetry.KindPathTransition,
		PathID: "entry-a-reality",
		From:   "healthy",
		To:     "suspect",
		Reason: "stall",
		Detail: "deep probe timeout",
	})
	clk.advance(2 * time.Second)
	_ = r2.Record(telemetry.Record{
		Kind:   telemetry.KindPathTransition,
		PathID: "entry-a-reality",
		From:   "suspect",
		To:     "failed",
		Reason: "stall",
		Detail: "freeze confirmed",
	})
	_ = r2.Record(telemetry.Record{
		Kind:   telemetry.KindPathSwitch,
		PathID: "entry-b-xhttp",
		Key:    "tcp",
		From:   "entry-a-reality",
		To:     "entry-b-xhttp",
		Reason: "stall",
	})
	clk.advance(56 * time.Second) // 09:18
	_ = r2.Record(telemetry.SnapshotRecord([]path.Info{
		{Path: "entry-a-reality", State: path.Failed, Flaps: 1, Verified: true},
		{Path: "entry-b-xhttp", State: path.Healthy, RTT: 69 * time.Millisecond, Cost: 69 * time.Millisecond, Verified: true},
	}))
	clk.advance(time.Minute) // 09:19
	_ = r2.Record(telemetry.SnapshotRecord([]path.Info{
		{Path: "entry-a-reality", State: path.Failed, Flaps: 1, Verified: true},
		{Path: "entry-b-xhttp", State: path.Healthy, RTT: 67 * time.Millisecond, Cost: 67 * time.Millisecond, Verified: true},
	}))
	clk.advance(time.Minute) // 09:20
	_ = r2.RecordSessionDown(telemetry.DownSignal, "SIGTERM")
	_ = r2.Close()

	return dir, clk.Now()
}

func TestCmdTimelineHumanAndFilters(t *testing.T) {
	dir, now := writeTimelineFixtureRing(t)

	// Full human output.
	var out, errBuf bytes.Buffer
	if err := cmdTimelineAt([]string{"--dir", dir}, &out, &errBuf, now); err != nil {
		t.Fatalf("cmdTimeline: %v (stderr: %s)", err, errBuf.String())
	}
	t.Logf("meshvpn timeline output:\n%s", out.String())
	for _, want := range []string{
		"2 session(s), 2 gap(s), 3 switch(es), 1 freeze check(s)",
		"GAP [CRASH]",
		"GAP [SLEEP",
		"freeze_check",
		"entry-a-reality -> entry-b-xhttp  reason=stall",
		"PATHS",
		"entry-a-reality",
		"entry-b-xhttp",
	} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("timeline missing %q:\n%s", want, out.String())
		}
	}

	// JSON output.
	out.Reset()
	if err := cmdTimelineAt([]string{"--dir", dir, "--json"}, &out, &errBuf, now); err != nil {
		t.Fatalf("cmdTimeline --json: %v", err)
	}
	var tl telemetry.Timeline
	if err := json.Unmarshal(out.Bytes(), &tl); err != nil {
		t.Fatalf("invalid json: %v\n%s", err, out.String())
	}
	if len(tl.Sessions) != 2 || len(tl.Gaps) != 2 || len(tl.Switches) != 3 || len(tl.FreezeChecks) != 1 {
		t.Fatalf("unexpected JSON timeline summary: %+v", tl)
	}

	// --session prefix filter.
	out.Reset()
	if err := cmdTimelineAt([]string{"--dir", dir, "--session", "2222", "--json"}, &out, &errBuf, now); err != nil {
		t.Fatalf("cmdTimeline --session: %v", err)
	}
	var tlSess telemetry.Timeline
	if err := json.Unmarshal(out.Bytes(), &tlSess); err != nil {
		t.Fatal(err)
	}
	if len(tlSess.Sessions) != 1 || tlSess.Sessions[0].SessionID != "22220000000000000000000000000002" {
		t.Fatalf("--session filter failed: %+v", tlSess.Sessions)
	}

	// --since 10m filter (excludes session 1 at 09:00..09:01 and crash gap ending at 09:05).
	out.Reset()
	if err := cmdTimelineAt([]string{"--dir", dir, "--since", "10m", "--json"}, &out, &errBuf, now); err != nil {
		t.Fatalf("cmdTimeline --since: %v", err)
	}
	var tlSince telemetry.Timeline
	if err := json.Unmarshal(out.Bytes(), &tlSince); err != nil {
		t.Fatal(err)
	}
	if len(tlSince.Sessions) != 1 || tlSince.Sessions[0].SessionID != "22220000000000000000000000000002" {
		t.Fatalf("--since 10m sessions = %+v, want only session 2", tlSince.Sessions)
	}
}

func TestRecordUserDown(t *testing.T) {
	dir := t.TempDir()
	clk := &testClock{wall: time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)}

	// Open session without session.down -> `meshvpn down` closes it with reason=user.
	rec, err := telemetry.Open(telemetry.Config{
		Dir:       dir,
		Clock:     clk,
		SessionID: "33330000000000000000000000000001",
	})
	if err != nil {
		t.Fatal(err)
	}
	_ = rec.RecordSessionUp("tun", []string{"p1"})
	_ = rec.Close()

	clk.advance(2 * time.Minute)
	if err := recordUserDown(dir, "", clk); err != nil {
		t.Fatal(err)
	}

	recs, torn, err := telemetry.ReadDir(dir)
	if err != nil || torn != 0 || len(recs) != 2 {
		t.Fatalf("recs=%d torn=%d err=%v", len(recs), torn, err)
	}
	if recs[1].Kind != telemetry.KindSessionDown || recs[1].Reason != telemetry.DownUser {
		t.Fatalf("got %+v, want session.down reason=user", recs[1])
	}

	// Systemd ExecStopPost (SERVICE_RESULT=success) right after a clean SIGTERM stop
	// must NOT append a duplicate user down marker.
	dir2 := t.TempDir()
	rec2, err := telemetry.Open(telemetry.Config{
		Dir:       dir2,
		Clock:     clk,
		SessionID: "44440000000000000000000000000002",
	})
	if err != nil {
		t.Fatal(err)
	}
	_ = rec2.RecordSessionUp("tun", []string{"p1"})
	clk.advance(time.Minute)
	_ = rec2.RecordSessionDown(telemetry.DownSignal, "SIGTERM")
	_ = rec2.Close()

	clk.advance(time.Second)
	if err := recordUserDown(dir2, "success", clk); err != nil {
		t.Fatal(err)
	}
	recs2, _, err := telemetry.ReadDir(dir2)
	if err != nil || len(recs2) != 2 {
		t.Fatalf("systemd ExecStopPost wrote extra record: len=%d err=%v", len(recs2), err)
	}
}

func TestDispatchTimelineEmptyDir(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "nonexistent")
	var out, errBuf bytes.Buffer
	rc := dispatch([]string{"timeline", "--dir", dir}, &out, &errBuf)
	if rc != 0 {
		t.Fatalf("rc=%d stderr=%s", rc, errBuf.String())
	}
	if !strings.Contains(out.String(), "no events") {
		t.Fatalf("unexpected output: %s", out.String())
	}
	// Verify empty dir wasn't created by read-only timeline command.
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Errorf("timeline created missing directory %s", dir)
	}
}

package telemetry

import (
	"bytes"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"meshvpn.local/spec/vectors"
)

func TestSpecVectorsClassification(t *testing.T) {
	suite := vectors.MustLoad(t, "telemetry/classification")
	vecDir := filepath.Join(vectors.Dir(), "telemetry")

	suite.Run(t, func(t *testing.T, c vectors.Case) {
		var fname string
		c.MustInput(t, "file", &fname)

		var at time.Time
		if c.HasInput("at") {
			var atStr string
			c.MustInput(t, "at", &atStr)
			var err error
			at, err = ParseTimestamp(atStr)
			if err != nil {
				t.Fatalf("parse input.at %q: %v", atStr, err)
			}
		}

		recs, torn, err := ReadFile(filepath.Join(vecDir, fname))
		if err != nil {
			t.Fatalf("ReadFile(%s): %v", fname, err)
		}
		got := Analyze(recs, torn, AnalyzeOptions{At: at})

		var wantSessions []SessionSummary
		c.MustExpect(t, "sessions", &wantSessions)
		if !reflect.DeepEqual(got.Sessions, wantSessions) {
			t.Errorf("sessions:\n got  %+v\n want %+v", got.Sessions, wantSessions)
		}

		var wantGaps []Gap
		c.MustExpect(t, "gaps", &wantGaps)
		if !reflect.DeepEqual(got.Gaps, wantGaps) {
			t.Errorf("gaps:\n got  %+v\n want %+v", got.Gaps, wantGaps)
		}

		type expectSwitch struct {
			TS     string `json:"ts"`
			Key    string `json:"key"`
			From   string `json:"from"`
			To     string `json:"to"`
			Reason string `json:"reason"`
		}
		var wantSwitches []expectSwitch
		c.MustExpect(t, "switches", &wantSwitches)
		gotSwitches := make([]expectSwitch, 0, len(got.Switches))
		for _, sw := range got.Switches {
			gotSwitches = append(gotSwitches, expectSwitch{
				TS: sw.TS, Key: sw.Key, From: sw.From, To: sw.To, Reason: sw.Reason,
			})
		}
		if !reflect.DeepEqual(gotSwitches, wantSwitches) {
			t.Errorf("switches:\n got  %+v\n want %+v", gotSwitches, wantSwitches)
		}

		var wantFreeze int
		c.MustExpect(t, "freeze_checks", &wantFreeze)
		if len(got.FreezeChecks) != wantFreeze {
			t.Errorf("freeze_checks = %d, want %d", len(got.FreezeChecks), wantFreeze)
		}

		var wantTorn int
		c.MustExpect(t, "torn_lines", &wantTorn)
		if got.TornLines != wantTorn {
			t.Errorf("torn_lines = %d, want %d", got.TornLines, wantTorn)
		}

		var wantDropped uint64
		c.MustExpect(t, "dropped", &wantDropped)
		if got.Dropped != wantDropped {
			t.Errorf("dropped = %d, want %d", got.Dropped, wantDropped)
		}

		var wantPaths map[string]*PathSummary
		c.MustExpect(t, "paths", &wantPaths)
		if !reflect.DeepEqual(got.Paths, wantPaths) {
			t.Errorf("paths:\n got  %+v\n want %+v", got.Paths, wantPaths)
		}
	})
}

func TestFormatTimelineSmoke(t *testing.T) {
	vecDir := filepath.Join(vectors.Dir(), "telemetry")
	recs, torn, err := ReadFile(filepath.Join(vecDir, "degrading_channel.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	tl := Analyze(recs, torn, AnalyzeOptions{})
	var buf bytes.Buffer
	FormatTimeline(&buf, tl)
	out := buf.String()
	t.Logf("sample timeline output:\n%s", out)

	for _, want := range []string{
		"1 session(s), 0 gap(s), 2 switch(es), 1 freeze check(s), dropped=3",
		"freeze_check",
		"p1 -> p2",
		"reason=stall",
		"PATHS",
		"healthy=1m33s",
		"failed=1m25s",
	} {
		if !bytes.Contains(buf.Bytes(), []byte(want)) {
			t.Errorf("timeline missing %q:\n%s", want, out)
		}
	}
}

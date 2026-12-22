package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"meshvpn.local/client/agent"
	"meshvpn.local/core/path"
)

func TestExplainTextAndJSON(t *testing.T) {
	at := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	snap := agent.Snapshot{
		At: at,
		Paths: []path.Info{{
			Path:     "p-entry-a",
			State:    path.Healthy,
			Verified: true,
			Conns:    2,
			RTT:      45 * time.Millisecond,
			Cost:     50 * time.Millisecond,
			Flaps:    1,
			Reason:   path.ReasonPrimary,
		}},
		Switches: []path.Switch{{
			At:     at.Add(-time.Minute),
			Key:    "tcp",
			From:   "p-entry-b",
			To:     "p-entry-a",
			Reason: path.ReasonUpgrade,
		}},
		History: []path.Transition{{
			At:     at.Add(-2 * time.Minute),
			Path:   "p-entry-a",
			From:   path.Suspect,
			To:     path.Healthy,
			Reason: path.ReasonRecovering,
		}},
		Stats: path.Stats{Probes: 5, DeepProbes: 1, NewHandshakes: 1, DeepBytes: 65536},
	}

	file := filepath.Join(t.TempDir(), "explain.json")
	if err := writeSnapshot(file, snap); err != nil {
		t.Fatal(err)
	}

	var out, errBuf bytes.Buffer
	if code := dispatch([]string{"explain", file}, &out, &errBuf); code != 0 {
		t.Fatalf("explain text exit=%d stderr=%s", code, errBuf.String())
	}
	for _, want := range []string{"snapshot at 2026-12-22T12:00:00Z", "p-entry-a", "tcp p-entry-b -> p-entry-a", "probes=5 deep=1"} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("text output missing %q:\n%s", want, out.String())
		}
	}

	for _, args := range [][]string{
		{"explain", "--json", file},
		{"explain", file, "--json"},
	} {
		out.Reset()
		errBuf.Reset()
		if code := dispatch(args, &out, &errBuf); code != 0 {
			t.Fatalf("%v exit=%d stderr=%s", args, code, errBuf.String())
		}
		var got agent.Snapshot
		if err := json.Unmarshal(out.Bytes(), &got); err != nil {
			t.Fatalf("%v invalid JSON: %v\n%s", args, err, out.String())
		}
		if !got.At.Equal(at) || len(got.Paths) != 1 || got.Paths[0].Path != "p-entry-a" ||
			len(got.Switches) != 1 || got.Switches[0].Key != "tcp" ||
			len(got.History) != 1 || got.Stats.Probes != 5 {
			t.Fatalf("%v unexpected snapshot: %+v", args, got)
		}
	}
}

func TestExplainErrorsAndHelp(t *testing.T) {
	var out, errBuf bytes.Buffer
	for _, args := range [][]string{
		{"explain"},
		{"explain", "--json"},
		{"explain", "a.json", "b.json"},
	} {
		out.Reset()
		errBuf.Reset()
		if code := dispatch(args, &out, &errBuf); code == 0 {
			t.Fatalf("%v succeeded, want non-zero", args)
		}
	}

	corrupt := filepath.Join(t.TempDir(), "corrupt.json")
	if err := os.WriteFile(corrupt, []byte("{bad"), 0o600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errBuf.Reset()
	if code := dispatch([]string{"explain", "--json", corrupt}, &out, &errBuf); code == 0 {
		t.Fatalf("corrupt json succeeded, want non-zero")
	}

	out.Reset()
	errBuf.Reset()
	_ = dispatch([]string{"explain", "--help"}, &out, &errBuf)
	if !strings.Contains(errBuf.String(), "-json") {
		t.Fatalf("explain --help stderr missing -json: %s", errBuf.String())
	}

	out.Reset()
	errBuf.Reset()
	if code := dispatch([]string{"--help"}, &out, &errBuf); code != 0 {
		t.Fatalf("--help exit=%d", code)
	}
	if !strings.Contains(out.String(), "meshvpn explain [--json] FILE") {
		t.Fatalf("usage missing explain --json:\n%s", out.String())
	}
}

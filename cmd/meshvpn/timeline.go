package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"strconv"
	"strings"
	"time"

	"meshvpn.local/client/telemetry"
)

func cmdTimeline(args []string, stdout, stderr io.Writer) error {
	return cmdTimelineAt(args, stdout, stderr, time.Now().UTC())
}

func cmdTimelineAt(args []string, stdout, stderr io.Writer, now time.Time) error {
	fs := flag.NewFlagSet("timeline", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dir := fs.String("dir", "", "telemetry ring directory (default: client state dir)")
	since := fs.String("since", "", "show only events within this duration (e.g. 1h, 30m, 7d)")
	sessionID := fs.String("session", "", "filter by session ID (exact or prefix)")
	asJSON := fs.Bool("json", false, "output structured JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return errors.New("no positional arguments")
	}

	telDir := *dir
	if telDir == "" {
		telDir = telemetry.DefaultDir()
	}

	var sinceTime time.Time
	if *since != "" {
		d, err := parseSinceDuration(*since)
		if err != nil {
			return fmt.Errorf("--since: %w", err)
		}
		sinceTime = now.Add(-d)
	}

	recs, torn, err := telemetry.ReadDir(telDir)
	if err != nil {
		return err
	}
	tl := telemetry.Analyze(recs, torn, telemetry.AnalyzeOptions{
		Since:     sinceTime,
		SessionID: *sessionID,
		At:        now,
	})

	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(tl)
	}
	telemetry.FormatTimeline(stdout, tl)
	return nil
}

// parseSinceDuration accepts Go durations (1h, 30m, 15s) plus day shorthands (7d).
func parseSinceDuration(s string) (time.Duration, error) {
	s = strings.TrimSpace(s)
	if strings.HasSuffix(s, "d") {
		n, err := strconv.ParseFloat(strings.TrimSuffix(s, "d"), 64)
		if err == nil && n > 0 {
			return time.Duration(n * float64(24*time.Hour)), nil
		}
	}
	d, err := time.ParseDuration(s)
	if err != nil {
		return 0, err
	}
	if d <= 0 {
		return 0, fmt.Errorf("duration must be positive: %s", s)
	}
	return d, nil
}

// openTelemetry opens the always-on local flight recorder. Errors are logged
// as warnings so a read-only state directory never blocks VPN connectivity.
func openTelemetry(log *slog.Logger, dir string) *telemetry.Recorder {
	rec, err := telemetry.Open(telemetry.Config{Dir: dir})
	if err != nil {
		log.Warn("telemetry disabled", "dir", dir, "err", err.Error())
		return nil
	}
	return rec
}

// recordUserDown records session.down{reason:"user"} for `meshvpn down`.
// When invoked by systemd ExecStopPost after a clean SIGTERM stop
// (SERVICE_RESULT=success and the latest session already closed with reason=signal
// within 30 s), it does not overwrite the signal marker.
func recordUserDown(dir, serviceResult string, clk telemetry.Clock) error {
	if dir == "" {
		dir = telemetry.DefaultDir()
	}
	if clk == nil {
		clk = telemetry.NewSystemClock()
	}
	if serviceResult == "success" {
		if last, ok, err := telemetry.LastSessionInfo(dir); err == nil && ok && last.Closed && last.DownReason == telemetry.DownSignal {
			if clk.Now().Sub(last.LastTS) <= 30*time.Second {
				return nil
			}
		}
	}
	return telemetry.RecordExternalDown(telemetry.Config{
		Dir:   dir,
		Clock: clk,
	}, telemetry.DownUser, "meshvpn down")
}

func signalDetail(sig os.Signal) string {
	if sig == nil {
		return ""
	}
	switch sig.String() {
	case "terminated":
		return "SIGTERM"
	case "interrupt":
		return "SIGINT"
	default:
		return sig.String()
	}
}

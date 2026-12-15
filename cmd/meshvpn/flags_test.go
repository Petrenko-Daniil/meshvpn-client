package main

import (
	"bytes"
	"flag"
	"io"
	"reflect"
	"strings"
	"testing"

	"meshvpn.local/core/path"
)

// TestKernelFlagDefaultsAreDefaultConfig: without flags the client runs
// exactly path.DefaultConfig(), the configuration pathsim checks.
func TestKernelFlagDefaultsAreDefaultConfig(t *testing.T) {
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	kf := addKernelFlags(fs)
	if err := fs.Parse(nil); err != nil {
		t.Fatal(err)
	}
	if got, want := kf.config(), path.DefaultConfig(); !reflect.DeepEqual(got, want) {
		t.Fatalf("flag defaults %+v\nwant DefaultConfig %+v", got, want)
	}
}

func TestLoggerTraceDebugAndFormat(t *testing.T) {
	var warnBuf bytes.Buffer
	warnLog := newLogger(&warnBuf, "warn")
	warnLog.Debug("trace", "kind", "freeze.check")
	warnLog.Info("switch", "to", "B")
	if strings.Contains(warnBuf.String(), "freeze.check") {
		t.Fatalf("warn logger emitted debug trace: %s", warnBuf.String())
	}
	if !strings.Contains(warnBuf.String(), `"msg":"switch"`) {
		t.Fatalf("warn logger suppressed info switch: %s", warnBuf.String())
	}

	var dbgBuf bytes.Buffer
	dbgLog := newLogger(&dbgBuf, "debug")
	dbgLog.Debug("trace", "kind", "freeze.check", "num", formatTraceNum(map[string]float64{
		"gap_ms": 800.126,
		"soft":   1,
	}))
	out := dbgBuf.String()
	if !strings.Contains(out, `"msg":"trace"`) || !strings.Contains(out, `"num":"gap_ms=800.13 soft=1"`) {
		t.Fatalf("debug logger output: %s", out)
	}
}

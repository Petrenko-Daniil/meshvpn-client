package main

import (
	"flag"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"testing"

	"meshvpn.local/client/engine/geosplit"
)

func parseGeo(t *testing.T, args ...string) geoFlags {
	t.Helper()
	fs := flag.NewFlagSet("up", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	g := addGeoFlags(fs)
	if err := fs.Parse(args); err != nil {
		t.Fatal(err)
	}
	return g
}

func TestSetupGeo(t *testing.T) {
	run := t.TempDir()
	t.Setenv("RUNTIME_DIRECTORY", run)
	log := slog.New(slog.NewTextHandler(io.Discard, nil))

	const testOuterMark = 0x4d56

	off, err := setupGeo(parseGeo(t, "--geo-split=false"), testOuterMark, false, log)
	if err != nil || off != nil || off.engine() != nil {
		t.Fatalf("disabled geo-split: %v %v", off, err)
	}

	over := t.TempDir()
	if err := os.WriteFile(filepath.Join(over, geosplit.CIDRFile), []byte("198.51.100.0/24\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	g, err := setupGeo(parseGeo(t, "--geo-dir", over, "--geo-dns", "198.51.100.53"), testOuterMark, false, log)
	if err != nil {
		t.Fatal(err)
	}
	ec := g.engine()
	if ec.DirectMark != defaultDirectMark || ec.DomesticDNS.String() != "198.51.100.53" ||
		ec.IPRuleSet != filepath.Join(run, "geo", geosplit.IPRuleSetFile) {
		t.Fatalf("engine config %+v", ec)
	}
	b, err := os.ReadFile(ec.IPRuleSet)
	if err != nil || string(b) != `{"rules":[{"ip_cidr":["198.51.100.0/24"]}],"version":3}` {
		t.Fatalf("ip rule set %s %v", b, err)
	}

	// A broken override on reload keeps the previous files.
	if err := os.WriteFile(filepath.Join(over, geosplit.CIDRFile), []byte("not a cidr\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := g.reload(log); err == nil {
		t.Fatal("reload accepted a broken list")
	}
	if b2, _ := os.ReadFile(ec.IPRuleSet); string(b2) != string(b) {
		t.Fatal("broken reload replaced the rule set")
	}

	for _, bad := range [][]string{
		{"--geo-mark", "0"},
		{"--geo-mark", "19798"}, // equals --mark
		{"--geo-dns", "2001:db8::53"},
		{"--geo-dns", "dns.example"},
		{"--geo-dns", "127.0.0.53"},
		{"--geo-dir", over}, // broken list fails the start
	} {
		if _, err := setupGeo(parseGeo(t, bad...), testOuterMark, false, log); err == nil {
			t.Errorf("%v: want error", bad)
		}
	}
}

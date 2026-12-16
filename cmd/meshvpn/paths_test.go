package main

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"flag"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"meshvpn.local/client/enroll"
	"meshvpn.local/client/pathconf"
)

// TestRunAndPathsDumpBundle covers `meshvpn run --bundle` and `meshvpn paths
// dump`: both verify the bundle like `up --bundle` before using it.
func TestRunAndPathsDumpBundle(t *testing.T) {
	f := newCLITestFixture(t)
	stateDir := filepath.Join(t.TempDir(), "state")
	var out, errBuf bytes.Buffer
	if code := dispatch([]string{"keygen", "--state-dir", stateDir}, &out, &errBuf); code != 0 {
		t.Fatalf("keygen exit=%d stderr=%s", code, errBuf.String())
	}
	key, err := enroll.LoadKey(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	write := func(name string, raw []byte) string {
		p := filepath.Join(t.TempDir(), name)
		if err := os.WriteFile(p, raw, 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	good := write("b1.cbor", f.makeBundle(t, key.Public, 1, 10, false))
	bad := write("bad.cbor", f.makeBundle(t, key.Public, 2, 11, true))
	pin := []string{"--network-id", hex.EncodeToString(f.netID[:]), "--device-id", hex.EncodeToString(f.deviceID)}
	run := func(args ...string) (int, string, string) {
		out.Reset()
		errBuf.Reset()
		code := dispatch(args, &out, &errBuf)
		return code, out.String(), errBuf.String()
	}

	// run: no configuration at all fails with a clear message.
	if code, _, stderr := run("run", "--state-dir", stateDir); code == 0 || !strings.Contains(stderr, "need --paths FILE or --bundle FILE") {
		t.Fatalf("run without config: exit=%d stderr=%s", code, stderr)
	}
	// run: a tampered bundle is rejected before the engine starts.
	if code, _, stderr := run(append([]string{"run", "--bundle", bad, "--state-dir", stateDir}, pin...)...); code == 0 || stderr == "" {
		t.Fatalf("run --bundle tampered: exit=%d stderr=%s", code, stderr)
	}
	if code, _, _ := run("run", "--bundle", good, "--paths", "p.json", "--state-dir", stateDir); code == 0 {
		t.Fatal("run accepted both --bundle and --paths")
	}
	// The flags run parses load the verified bundle.
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	cf := addConfigFlags(fs)
	if err := fs.Parse(append([]string{"--bundle", good, "--state-dir", stateDir}, pin...)); err != nil {
		t.Fatal(err)
	}
	cfg, err := cf.load(nil)
	if err != nil {
		t.Fatalf("run config from --bundle: %v", err)
	}
	if eps, err := cfg.Endpoints(); err != nil || len(eps) != 1 || eps[0].Addr.String() != "198.51.100.10" {
		t.Fatalf("run endpoints = %v (%v)", eps, err)
	}

	// paths dump: from the bundle file, then from the active bundle it installed.
	dump := func(args ...string) *pathconf.File {
		t.Helper()
		code, stdout, stderr := run(append([]string{"paths", "dump", "--state-dir", stateDir}, args...)...)
		if code != 0 {
			t.Fatalf("paths dump %v: exit=%d stderr=%s", args, code, stderr)
		}
		var pf pathconf.File
		if err := json.Unmarshal([]byte(stdout), &pf); err != nil {
			t.Fatalf("paths dump output: %v\n%s", err, stdout)
		}
		if err := pf.Validate(); err != nil {
			t.Fatalf("paths dump output invalid: %v", err)
		}
		return &pf
	}
	pf := dump(append([]string{"--bundle", good}, pin...)...)
	if len(pf.Paths) != 1 || pf.Paths[0].Transport != pathconf.TrRealityVision {
		t.Fatalf("paths = %+v", pf.Paths)
	}
	pf = dump("--transport", " reality-vision ,awg")
	if len(pf.Paths) != 1 {
		t.Fatalf("filtered paths = %+v", pf.Paths)
	}
	if code, _, stderr := run("paths", "dump", "--state-dir", stateDir, "--transport", "awg"); code == 0 ||
		!strings.Contains(stderr, "available: reality-vision") {
		t.Fatalf("paths dump --transport awg: exit=%d stderr=%s", code, stderr)
	}
	if code, _, _ := run("paths", "dump", "--bundle", bad, "--state-dir", stateDir); code == 0 {
		t.Fatal("paths dump accepted a tampered bundle")
	}
	if code, _, stderr := run("paths"); code == 0 || !strings.Contains(stderr, "usage: meshvpn paths dump") {
		t.Fatalf("paths without subcommand: exit=%d stderr=%s", code, stderr)
	}

	// paths dump also reads a v0 paths.json, so its output feeds `run --paths`.
	raw, _ := json.Marshal(pf)
	pf2 := dump("--paths", write("paths.json", raw))
	if len(pf2.Paths) != 1 || pf2.Paths[0].ID != pf.Paths[0].ID {
		t.Fatalf("paths.json round trip = %+v", pf2.Paths)
	}
}

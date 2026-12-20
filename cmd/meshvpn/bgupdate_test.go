package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"meshvpn.local/client/enroll"
	"meshvpn.local/client/pathconf"
	"meshvpn.local/core/bundle"
	"meshvpn.local/core/path"
)

// fakeSetter records SetPaths calls and can fail the n-th one.
type fakeSetter struct {
	mu     sync.Mutex
	calls  []string
	failAt int
}

func (f *fakeSetter) SetPaths(_ context.Context, cands []path.Candidate, rebuild []path.PathID) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	ids := make([]path.PathID, len(cands))
	for i, c := range cands {
		ids[i] = c.Spec.ID
	}
	f.calls = append(f.calls, fmt.Sprintf("%v rebuild=%v", ids, rebuild))
	if len(f.calls) == f.failAt {
		return errors.New("engine: build failed")
	}
	return nil
}

// allowLog records the kill switch endpoint sets.
type allowLog struct{ sets []string }

func (a *allowLog) allow(_ context.Context, eps []pathconf.Endpoint) error {
	var b bytes.Buffer
	for i, e := range eps {
		if i > 0 {
			b.WriteByte(' ')
		}
		fmt.Fprintf(&b, "%s:%d/%s", e.Addr, e.Port, e.Proto)
	}
	a.sets = append(a.sets, "["+b.String()+"]")
	return nil
}

func entry(id string, ip byte) pathconf.Entry {
	ob, _ := json.Marshal(map[string]any{"type": "trojan", "server": fmt.Sprintf("198.51.100.%d", ip), "server_port": 443})
	return pathconf.Entry{ID: path.PathID(id), Entry: "n-" + id, Transport: "trojan", PriorMS: 100, Outbound: ob}
}

func file(es ...pathconf.Entry) *pathconf.File {
	return &pathconf.File{Version: pathconf.Version, Paths: es}
}

func quietLog() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

// TestApplierSwitchesPaths: added, removed and changed paths; under the
// kill switch the union is allowed first and the new set last; the
// resolver serves the new hops.
func TestApplierSwitchesPaths(t *testing.T) {
	prev := file(entry("A", 1), entry("B", 2))
	next := file(entry("B", 3), entry("C", 4)) // B moved to a new address
	live := newLiveConfig(prev)
	var ag fakeSetter
	var al allowLog
	b := &bundleApplier{live: live, agent: &ag, allow: al.allow, log: quietLog()}
	if err := b.switchTo(context.Background(), next); err != nil {
		t.Fatal(err)
	}
	if got := fmt.Sprint(ag.calls); got != "[[B C] rebuild=[B]]" {
		t.Fatalf("SetPaths %s", got)
	}
	want := "[[198.51.100.1:443/tcp 198.51.100.2:443/tcp 198.51.100.3:443/tcp 198.51.100.4:443/tcp] [198.51.100.3:443/tcp 198.51.100.4:443/tcp]]"
	if got := fmt.Sprint(al.sets); got != want {
		t.Fatalf("kill switch sets\n got %s\nwant %s", got, want)
	}
	hops, err := live.resolver(0)(path.PathSpec{ID: "B"})
	if err != nil || !bytes.Contains(hops[0], []byte("198.51.100.3")) {
		t.Fatalf("resolver after switch: %s %v", hops, err)
	}
}

// TestApplierRestoresOnFailure: a dataplane error restores the previous
// paths, resolver and kill switch set.
func TestApplierRestoresOnFailure(t *testing.T) {
	prev := file(entry("A", 1))
	live := newLiveConfig(prev)
	ag := fakeSetter{failAt: 1}
	var al allowLog
	b := &bundleApplier{live: live, agent: &ag, allow: al.allow, log: quietLog()}
	if err := b.switchTo(context.Background(), file(entry("C", 4))); err == nil {
		t.Fatal("switch ignored the dataplane error")
	}
	if live.cur.Load() != prev {
		t.Fatal("live config not restored")
	}
	if got := fmt.Sprint(ag.calls); got != "[[C] rebuild=[] [A] rebuild=[]]" {
		t.Fatalf("SetPaths %s", got)
	}
	if got := al.sets[len(al.sets)-1]; got != "[198.51.100.1:443/tcp]" {
		t.Fatalf("kill switch left at %s", got)
	}
}

// TestApplierRevokedClosesPaths: a signed bundle without our credentials
// closes every path and the kill switch allows no entry.
func TestApplierRevokedClosesPaths(t *testing.T) {
	live := newLiveConfig(file(entry("A", 1)))
	var ag fakeSetter
	var al allowLog
	b := &bundleApplier{live: live, agent: &ag, allow: al.allow, log: quietLog(),
		compile: func(*enroll.ActiveBundle) (*pathconf.File, error) { return nil, pathconf.ErrNoCredentials }}
	if err := b.apply(context.Background(), &enroll.ActiveBundle{Verified: verifiedSeq(7)}); err != nil {
		t.Fatal(err)
	}
	if got := fmt.Sprint(ag.calls); got != "[[] rebuild=[]]" {
		t.Fatalf("SetPaths %s", got)
	}
	if got := al.sets[len(al.sets)-1]; got != "[]" {
		t.Fatalf("kill switch left at %s", got)
	}
	// Any other compile error keeps the running paths.
	b.compile = func(*enroll.ActiveBundle) (*pathconf.File, error) { return nil, errors.New("bad transport") }
	if err := b.apply(context.Background(), &enroll.ActiveBundle{Verified: verifiedSeq(8)}); err == nil || len(ag.calls) != 1 {
		t.Fatalf("err = %v calls = %v", err, ag.calls)
	}
}

// TestApplierFixedKillSwitch: where the kill switch cannot change at run
// time, paths to new entries are left out until a restart.
func TestApplierFixedKillSwitch(t *testing.T) {
	prev := file(entry("A", 1))
	eps, _ := prev.Endpoints()
	live := newLiveConfig(prev)
	var ag fakeSetter
	b := &bundleApplier{live: live, agent: &ag, fixed: eps, log: quietLog()}
	if err := b.switchTo(context.Background(), file(entry("A", 1), entry("C", 4))); err != nil {
		t.Fatal(err)
	}
	if got := fmt.Sprint(ag.calls); got != "[[A] rebuild=[]]" {
		t.Fatalf("SetPaths %s", got)
	}
}

// TestBackgroundUpdateEndToEnd: an enrolled client's updater fetches seq 2
// from a TLS authority (the entry moved to a new address) and applies it
// in place: the path is rebuilt and the kill switch follows the entry.
func TestBackgroundUpdateEndToEnd(t *testing.T) {
	f := newCLITestFixture(t)
	stateDir := filepath.Join(t.TempDir(), "state")
	var out, errBuf bytes.Buffer
	if code := dispatch([]string{"keygen", "--state-dir", stateDir}, &out, &errBuf); code != 0 {
		t.Fatalf("keygen: %s", errBuf.String())
	}
	key, err := enroll.LoadKey(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	_, tok := f.token(t)
	_, authCfg, setBundle := startCLITLSAuthority(t, f, tok, key.Public)
	setBundle(f.makeBundle(t, key.Public, 1, 10, false), 1)
	inv, _ := json.Marshal(&enroll.Invite{
		Version: enroll.InviteVersion, NetworkID: hex.EncodeToString(f.netID[:]),
		DeviceID: hex.EncodeToString(f.deviceID), BundleToken: tok, Authorities: []enroll.Authority{authCfg},
	})
	invPath := filepath.Join(t.TempDir(), "invite.json")
	if err := os.WriteFile(invPath, inv, 0o600); err != nil {
		t.Fatal(err)
	}
	if code := dispatch([]string{"enroll", invPath, "--state-dir", stateDir}, &out, &errBuf); code != 0 {
		t.Fatalf("enroll: %s", errBuf.String())
	}
	cfg, err := loadUpConfig(upConfigOptions{StateDir: stateDir}, nil)
	if err != nil {
		t.Fatal(err)
	}
	live := newLiveConfig(cfg)
	var ag fakeSetter
	var al allowLog
	applier := &bundleApplier{live: live, agent: &ag, allow: al.allow, log: quietLog()}
	u := &enroll.Updater{Manager: enroll.NewManager(stateDir), Apply: applier.apply, Applied: activeSeq(stateDir), Log: quietLog()}

	if err := u.Once(context.Background()); err != nil || len(ag.calls) != 0 {
		t.Fatalf("round without a new bundle: err=%v calls=%v", err, ag.calls)
	}
	setBundle(f.makeBundle(t, key.Public, 2, 11, false), 2)
	if err := u.Once(context.Background()); err != nil {
		t.Fatal(err)
	}
	if u.Applied != 2 || len(ag.calls) != 1 {
		t.Fatalf("Applied=%d calls=%v", u.Applied, ag.calls)
	}
	id := cfg.Paths[0].ID
	if want := fmt.Sprintf("[%s] rebuild=[%s]", id, id); ag.calls[0] != want {
		t.Fatalf("SetPaths %s, want %s", ag.calls[0], want)
	}
	if got := al.sets[len(al.sets)-1]; got != "[198.51.100.11:443/tcp]" {
		t.Fatalf("kill switch left at %s", got)
	}
}

func verifiedSeq(seq uint64) *bundle.Verified {
	return &bundle.Verified{Bundle: &bundle.NetworkBundle{Seq: seq}}
}

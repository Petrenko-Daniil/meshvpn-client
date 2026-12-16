package agent

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
	"testing"
	"time"

	"meshvpn.local/core/path"
)

// histDP records every EnsurePaths call (path ids, in order) and can fail
// the n-th one.
type histDP struct {
	*fakeDP
	hmu    sync.Mutex
	calls  [][]path.PathID
	failAt int // 1-based call index to fail; 0 never
}

func (h *histDP) EnsurePaths(ctx context.Context, specs []path.PathSpec) error {
	h.hmu.Lock()
	ids := make([]path.PathID, len(specs))
	for i, s := range specs {
		ids[i] = s.ID
	}
	h.calls = append(h.calls, ids)
	n := len(h.calls)
	h.hmu.Unlock()
	if n == h.failAt {
		return errors.New("dataplane: build failed")
	}
	return h.fakeDP.EnsurePaths(ctx, specs)
}

func (h *histDP) history() string {
	h.hmu.Lock()
	defer h.hmu.Unlock()
	return fmt.Sprint(h.calls)
}

func cand(id path.PathID, node string) path.Candidate {
	return path.Candidate{Spec: path.PathSpec{ID: id, Hops: []path.Hop{{Node: node, Transport: "t"}}, CarryUDP: true}, Prior: 100 * time.Millisecond}
}

func startHist(t *testing.T) (*Agent, *histDP) {
	t.Helper()
	a := New(Config{TickInterval: time.Hour}, cands())
	dp := &histDP{fakeDP: newFakeDP()}
	if err := a.Start(dp); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { a.Stop(); dp.shutdown() })
	return a, dp
}

func kernelPaths(a *Agent) []path.PathID {
	var ids []path.PathID
	for _, in := range a.Snapshot().Paths {
		ids = append(ids, in.Path)
	}
	slices.Sort(ids)
	return ids
}

func TestSetPathsBeforeStart(t *testing.T) {
	a := New(Config{TickInterval: time.Hour}, cands())
	if err := a.SetPaths(context.Background(), cands(), nil); err == nil {
		t.Fatal("SetPaths before Start succeeded")
	}
}

// TestSetPathsAddsAndRemoves: one EnsurePaths with the new set; the
// kernel routes only over paths of the new set.
func TestSetPathsAddsAndRemoves(t *testing.T) {
	a, dp := startHist(t)
	if err := a.SetPaths(context.Background(), []path.Candidate{cand("B", "n2"), cand("C", "n3")}, nil); err != nil {
		t.Fatal(err)
	}
	if got := dp.history(); got != "[[A B] [B C]]" {
		t.Fatalf("EnsurePaths calls %s", got)
	}
	if got := fmt.Sprint(kernelPaths(a)); got != "[B C]" {
		t.Fatalf("kernel paths %s", got)
	}
	for range 10 {
		if d := a.Decider().Route(path.ConnMeta{Network: "tcp"}); d.Reject || (d.Path != "B" && d.Path != "C") {
			t.Fatalf("route %+v", d)
		}
	}
}

// TestSetPathsRebuild: a path whose hop configuration changed under the
// same id is removed from the dataplane before it is built again.
func TestSetPathsRebuild(t *testing.T) {
	a, dp := startHist(t)
	if err := a.SetPaths(context.Background(), cands(), []path.PathID{"B"}); err != nil {
		t.Fatal(err)
	}
	if got := dp.history(); got != "[[A B] [A] [A B]]" {
		t.Fatalf("EnsurePaths calls %s", got)
	}
	if got := fmt.Sprint(kernelPaths(a)); got != "[A B]" {
		t.Fatalf("kernel paths %s", got)
	}
}

// TestSetPathsEmptyFailsClosed: no paths (a bundle without our
// credentials) closes everything and refuses new connections.
func TestSetPathsEmptyFailsClosed(t *testing.T) {
	a, dp := startHist(t)
	if err := a.SetPaths(context.Background(), nil, nil); err != nil {
		t.Fatal(err)
	}
	if got := dp.history(); got != "[[A B] []]" {
		t.Fatalf("EnsurePaths calls %s", got)
	}
	if d := a.Decider().Route(path.ConnMeta{Network: "tcp"}); !d.Reject {
		t.Fatalf("route with no paths: %+v", d)
	}
}

// TestSetPathsDataplaneError: a failed build leaves the kernel on the
// kept paths; restoring the old set works.
func TestSetPathsDataplaneError(t *testing.T) {
	a, dp := startHist(t)
	dp.failAt = 2
	if err := a.SetPaths(context.Background(), []path.Candidate{cand("B", "n2"), cand("C", "n3")}, nil); err == nil {
		t.Fatal("SetPaths ignored the dataplane error")
	}
	if got := fmt.Sprint(kernelPaths(a)); got != "[B]" {
		t.Fatalf("kernel paths after failure %s", got)
	}
	if d := a.Decider().Route(path.ConnMeta{Network: "tcp"}); d.Path != "B" {
		t.Fatalf("route after failure %+v", d)
	}
	if err := a.SetPaths(context.Background(), cands(), nil); err != nil {
		t.Fatal(err)
	}
	if got := fmt.Sprint(kernelPaths(a)); got != "[A B]" {
		t.Fatalf("kernel paths after restore %s", got)
	}
}

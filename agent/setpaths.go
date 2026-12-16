package agent

import (
	"context"
	"errors"

	"meshvpn.local/core/path"
)

// SetPaths replaces the candidate paths of a started agent, e.g. after a
// new bundle (issue #19), without restarting the engine. Paths whose id
// stays keep their kernel state and live connections; paths in rebuild
// (same id, new hop configuration) are torn down and built again; paths
// no longer listed are closed. An empty cands leaves no path: every new
// connection is refused (fail-closed).
//
// The kernel never routes to a path the dataplane lacks: it first drops
// to the kept paths, the dataplane then removes the others and builds the
// new ones, and only then does the kernel see the new set. On a dataplane
// error the agent is left on the kept paths; the caller restores the old
// set with another SetPaths.
func (a *Agent) SetPaths(ctx context.Context, cands []path.Candidate, rebuild []path.PathID) error {
	a.setMu.Lock()
	defer a.setMu.Unlock()

	a.mu.Lock()
	if !a.ready {
		a.mu.Unlock()
		return errors.New("agent: SetPaths before Start")
	}
	dp := a.dp
	old := make(map[path.PathID]bool, len(a.specs))
	for _, s := range a.specs {
		old[s.ID] = true
	}
	redo := make(map[path.PathID]bool, len(rebuild))
	for _, id := range rebuild {
		redo[id] = true
	}
	var keep []path.Candidate
	var keepSpecs []path.PathSpec
	rebuilding := false
	for _, c := range cands {
		switch {
		case !old[c.Spec.ID]:
		case redo[c.Spec.ID]:
			rebuilding = true
		default:
			keep = append(keep, c)
			keepSpecs = append(keepSpecs, c.Spec)
		}
	}
	a.k.SetPaths(keep)
	a.mu.Unlock()

	if rebuilding {
		// Remove the paths to rebuild first: the dataplane keeps a path
		// whose id it already knows.
		if err := dp.EnsurePaths(ctx, keepSpecs); err != nil {
			a.setSpecs(keepSpecs)
			return err
		}
	}
	specs := make([]path.PathSpec, len(cands))
	for i, c := range cands {
		specs[i] = c.Spec
	}
	if err := dp.EnsurePaths(ctx, specs); err != nil {
		a.setSpecs(keepSpecs)
		return err
	}
	a.mu.Lock()
	a.k.SetPaths(cands)
	a.specs = specs
	a.mu.Unlock()
	return nil
}

func (a *Agent) setSpecs(specs []path.PathSpec) {
	a.mu.Lock()
	a.specs = specs
	a.mu.Unlock()
}

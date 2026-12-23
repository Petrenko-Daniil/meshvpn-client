package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"sync/atomic"
	"time"

	"meshvpn.local/client/engine"
	"meshvpn.local/client/enroll"
	"meshvpn.local/client/pathconf"
	"meshvpn.local/core/path"
)

// liveConfig is the path configuration a running `up` / `run` serves. The
// engine's resolver and probe targets read it at each use, so paths built
// after a bundle update (issue #19) get the new hops.
type liveConfig struct{ cur atomic.Pointer[pathconf.File] }

func newLiveConfig(f *pathconf.File) *liveConfig {
	l := &liveConfig{}
	l.cur.Store(f)
	return l
}

// resolver is the engine's HopResolver; mark (non-zero under `up`) is set
// on the hops dialed from this device.
func (l *liveConfig) resolver(mark uint32) engine.HopResolver {
	return func(spec path.PathSpec) ([]json.RawMessage, error) {
		return l.cur.Load().MarkedResolver(mark)(spec)
	}
}

func (l *liveConfig) probeTargetFor(id path.PathID) string { return l.cur.Load().ProbeTargetOf(id) }

// pathSetter is the agent as the bundle applier sees it.
type pathSetter interface {
	SetPaths(ctx context.Context, cands []path.Candidate, rebuild []path.PathID) error
}

// bundleApplier puts a new verified bundle into service in a running
// client, as a restart would but without one: the engine, the TUN and the
// kill switch stay; paths are added, removed or rebuilt in place.
type bundleApplier struct {
	live  *liveConfig
	agent pathSetter
	// allow, if set (`up` on Linux), replaces the entry endpoints the
	// kill switch lets out.
	allow func(ctx context.Context, eps []pathconf.Endpoint) error
	// fixed, if set (`up` where the kill switch cannot be changed at run
	// time), are the only endpoints paths may use; paths to other entries
	// wait for a restart.
	fixed  []pathconf.Endpoint
	status *statusWriter
	log    *slog.Logger
	// compile defaults to pathconf.FromBundle (tests replace it).
	compile func(*enroll.ActiveBundle) (*pathconf.File, error)
}

func compileActive(b *enroll.ActiveBundle) (*pathconf.File, error) {
	return pathconf.FromBundle(b.Verified.View, b.Verified.Creds, b.NowHLC)
}

// apply is the Updater's Apply.
func (b *bundleApplier) apply(ctx context.Context, active *enroll.ActiveBundle) error {
	compile := b.compile
	if compile == nil {
		compile = compileActive
	}
	next, err := compile(active)
	switch {
	case errors.Is(err, pathconf.ErrNoCredentials):
		// A signed bundle without our credentials: the device is revoked
		// (or its credentials expired). A restart would refuse to start;
		// the running client closes every path and keeps the kill switch.
		b.log.Error("bundle grants this device no entry (revoked?): closing every path; the kill switch stays",
			"seq", active.Verified.Bundle.Seq)
		b.status.setError(fmt.Sprintf("bundle seq %d grants this device no entry", active.Verified.Bundle.Seq))
		next = &pathconf.File{Version: pathconf.Version}
	case err != nil:
		err = fmt.Errorf("compile bundle seq %d: %w", active.Verified.Bundle.Seq, err)
		b.status.setError(err.Error())
		return err
	}
	if err := b.switchTo(ctx, next); err != nil {
		b.status.setError("bundle update: " + err.Error())
		return err
	}
	b.status.setConfig(next, active.Verified.Bundle.Seq)
	b.status.setBundleMeta(active.Verified.Bundle.Seq, active.SoftExpiryAt())
	return nil
}

// switchTo replaces the running configuration with next. Under the kill
// switch the new entries are allowed before they can be dialed and the
// old ones are dropped only after the paths have moved.
func (b *bundleApplier) switchTo(ctx context.Context, next *pathconf.File) error {
	prev := b.live.cur.Load()
	if b.fixed != nil {
		next = b.withinFixed(next)
	}
	var prevEps, nextEps []pathconf.Endpoint
	if b.allow != nil {
		var err error
		if nextEps, err = next.Endpoints(); err != nil {
			return err
		}
		prevEps, _ = prev.Endpoints()
		if err := b.allow(ctx, unionEndpoints(prevEps, nextEps)); err != nil {
			return fmt.Errorf("kill switch: %w", err)
		}
	}
	rebuild, added, removed := diffPaths(prev, next)
	b.live.cur.Store(next)
	if err := b.agent.SetPaths(ctx, next.Candidates(), rebuild); err != nil {
		b.live.cur.Store(prev)
		if rerr := b.agent.SetPaths(ctx, prev.Candidates(), rebuild); rerr != nil {
			b.log.Error("previous paths not restored", "err", rerr.Error())
		}
		if b.allow != nil {
			_ = b.allow(ctx, prevEps)
		}
		return err
	}
	if b.allow != nil {
		if err := b.allow(ctx, nextEps); err != nil {
			b.log.Warn("kill switch still allows the previous entries", "err", err.Error())
		}
	}
	b.log.Info("paths replaced", "paths", len(next.Paths), "added", added, "removed", removed, "rebuilt", len(rebuild))
	return nil
}

// withinFixed drops the paths whose entry endpoints the kill switch does
// not allow.
func (b *bundleApplier) withinFixed(next *pathconf.File) *pathconf.File {
	out := *next
	out.Paths = nil
	var skipped []string
	for _, p := range next.Paths {
		one := &pathconf.File{Version: next.Version, Paths: []pathconf.Entry{p}}
		eps, err := one.Endpoints()
		if err == nil && subsetEndpoints(eps, b.fixed) {
			out.Paths = append(out.Paths, p)
		} else {
			skipped = append(skipped, string(p.ID))
		}
	}
	if len(skipped) > 0 {
		b.log.Warn("new entries need a restart of `meshvpn up` on this OS (the kill switch is fixed at start)", "paths", skipped)
	}
	return &out
}

// diffPaths lists the paths of next that keep their id but not their hop
// configuration (to rebuild), and counts added and removed ids.
func diffPaths(prev, next *pathconf.File) (rebuild []path.PathID, added, removed int) {
	old := make(map[path.PathID]pathconf.Entry, len(prev.Paths))
	for _, p := range prev.Paths {
		old[p.ID] = p
	}
	seen := make(map[path.PathID]bool, len(next.Paths))
	for _, p := range next.Paths {
		seen[p.ID] = true
		o, ok := old[p.ID]
		if !ok {
			added++
			continue
		}
		if o.Entry != p.Entry || o.Exit != p.Exit || o.Transport != p.Transport ||
			o.UDP != p.UDP || o.Warm != p.Warm || !bytes.Equal(o.Outbound, p.Outbound) {
			rebuild = append(rebuild, p.ID)
		}
	}
	for id := range old {
		if !seen[id] {
			removed++
		}
	}
	return rebuild, added, removed
}

func unionEndpoints(a, b []pathconf.Endpoint) []pathconf.Endpoint {
	out := slices.Clone(a)
	for _, e := range b {
		if !slices.Contains(out, e) {
			out = append(out, e)
		}
	}
	return out
}

func subsetEndpoints(a, of []pathconf.Endpoint) bool {
	for _, e := range a {
		if !slices.Contains(of, e) {
			return false
		}
	}
	return true
}

// bundleUpdaterSetup is what `up` / `run` hand to startBundleUpdater.
type bundleUpdaterSetup struct {
	stateDir string
	// enabled: the configuration came from the enrolled bundle (not an
	// explicit --paths file).
	enabled bool
	// seq of the active bundle read before the configuration was loaded
	// (an older value only costs one no-op apply).
	seq     uint64
	tunnel  *authorityTunnel
	applier *bundleApplier
	log     *slog.Logger
}

// activeSeq returns the seq of the active bundle in stateDir (0 if none).
func activeSeq(stateDir string) uint64 {
	s, err := enroll.NewStore(stateDir).LoadState()
	if err != nil || s.Bundle == nil {
		return 0
	}
	return s.Bundle.Seq
}

// startBundleUpdater runs the background bundle updater (issue #19) of
// an enrolled `up` / `run`: authorities directly first (under `up` the
// kill switch sends that through the tunnel as well; the authority then
// sees the entry's address), then through the engine's control proxy.
// The returned stop waits for a running round to end.
func startBundleUpdater(cfg bundleUpdaterSetup) (stop func()) {
	log := cfg.log
	if !cfg.enabled {
		log.Info("background bundle updates off (explicit --paths)")
		return func() {}
	}
	store := enroll.NewStore(cfg.stateDir)
	st, err := store.LoadState()
	if err != nil || len(store.Authorities(st)) == 0 {
		log.Info("background bundle updates off (not enrolled with an authority)")
		return func() {}
	}
	mgr := enroll.NewManager(cfg.stateDir)
	mgr.Log = log
	if ch := cfg.tunnel.channel(); ch != nil {
		mgr.Fallback = []enroll.Channel{*ch}
	}
	u := &enroll.Updater{Manager: mgr, Apply: cfg.applier.apply, Applied: cfg.seq, Log: log}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		u.Run(ctx)
	}()
	log.Info("background bundle updates on", "interval", enroll.DefaultUpdateInterval.String(),
		"seq", cfg.seq, "fallback", len(mgr.Fallback) > 0)
	return func() {
		cancel()
		select {
		case <-done:
		case <-time.After(10 * time.Second):
			log.Warn("background bundle update still running at stop")
		}
	}
}

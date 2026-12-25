package androidvpn

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"meshvpn.local/client/engine"
	"meshvpn.local/client/enroll"
	"meshvpn.local/client/pathconf"
	"meshvpn.local/core/path"
)

const updaterStopTimeout = 10 * time.Second

var errApplierClosed = errors.New("androidvpn: session stopped")

// liveConfig holds the path configuration served by a running Android VPN
// session. The engine's HopResolver and ProbeTargetFor read it atomically on
// every use so paths added or rebuilt by a bundle update resolve to the new
// hops together with the running agent.
type liveConfig struct {
	cur atomic.Pointer[pathconf.File]
}

func newLiveConfig(f *pathconf.File) *liveConfig {
	l := &liveConfig{}
	l.cur.Store(f)
	return l
}

func (l *liveConfig) resolver() engine.HopResolver {
	return func(spec path.PathSpec) ([]json.RawMessage, error) {
		f := l.cur.Load()
		if f == nil {
			return nil, errors.New("androidvpn: no active path config")
		}
		return f.MarkedResolver(0)(spec)
	}
}

func (l *liveConfig) probeTargetFor(id path.PathID) string {
	f := l.cur.Load()
	if f == nil {
		return ""
	}
	return f.ProbeTargetOf(id)
}

type pathSetter interface {
	SetPaths(ctx context.Context, cands []path.Candidate, rebuild []path.PathID) error
}

// bundleApplier atomically applies verified signed bundles to both liveConfig
// (engine HopResolver / ProbeTargetFor) and the running agent (SetPaths).
type bundleApplier struct {
	live   *liveConfig
	setter pathSetter
	// compile defaults to compileActive; replaced in unit tests.
	compile func(*enroll.ActiveBundle) (*pathconf.File, error)
	// onApplied records the updated path metadata, bundle sequence, and any
	// revocation notice after SetPaths succeeds.
	onApplied func(next *pathconf.File, seq uint64, lastErr string)
	// onError records an apply failure while keeping the previous config.
	onError func(err error)

	closing    atomic.Bool
	mu         sync.Mutex
	closed     bool
	appliedSeq uint64
}

func (b *bundleApplier) beginClose() {
	b.closing.Store(true)
}

// close marks the applier closed under b.mu so no subsequent apply can touch
// the runtime. It waits up to timeout for any in-flight apply to finish.
// When close returns true, b.closed is true and no apply is running or can
// start, so the caller may shut down the runtime immediately.
// When close returns false (an in-flight apply is still holding b.mu after
// timeout), onLateClose runs as soon as that apply releases b.mu and b.closed
// has been set, keeping Shutdown ordered after SetPaths without letting Stop
// block forever.
func (b *bundleApplier) close(timeout time.Duration, onLateClose func()) bool {
	b.closing.Store(true)
	if b.mu.TryLock() {
		b.closed = true
		b.mu.Unlock()
		return true
	}
	done := make(chan struct{})
	var handedOff atomic.Bool
	go func() {
		b.mu.Lock()
		b.closed = true
		b.mu.Unlock()
		if handedOff.Swap(true) && onLateClose != nil {
			onLateClose()
		}
		close(done)
	}()
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-done:
		return true
	case <-timer.C:
		if handedOff.Swap(true) {
			<-done
			return true
		}
		return false
	}
}

func compileActive(b *enroll.ActiveBundle) (*pathconf.File, error) {
	return pathconf.FromBundle(b.Verified.View, b.Verified.Creds, b.NowHLC)
}

func (b *bundleApplier) applied() uint64 {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.appliedSeq
}

// apply is the enroll.Updater Apply callback (and also serves explicit
// ApplyBundle / RefreshBundle calls). It serializes concurrent updates,
// rejects older sequences as defense-in-depth, and rolls back both liveConfig
// and the agent if SetPaths fails.
func (b *bundleApplier) apply(ctx context.Context, active *enroll.ActiveBundle) error {
	if active == nil || active.Verified == nil || active.Verified.Bundle == nil {
		return errors.New("androidvpn: empty verified bundle")
	}

	b.mu.Lock()
	defer b.mu.Unlock()

	if b.closed || b.closing.Load() {
		return errApplierClosed
	}
	if err := ctx.Err(); err != nil {
		return err
	}

	seq := active.Verified.Bundle.Seq
	if b.appliedSeq > 0 {
		if seq < b.appliedSeq {
			return fmt.Errorf("androidvpn: bundle seq %d is older than applied seq %d", seq, b.appliedSeq)
		}
		if seq == b.appliedSeq {
			return nil
		}
	}

	compile := b.compile
	if compile == nil {
		compile = compileActive
	}
	next, err := compile(active)
	if b.closed || b.closing.Load() {
		return errApplierClosed
	}
	var revokedMsg string
	switch {
	case errors.Is(err, pathconf.ErrNoCredentials):
		// Signed bundle without credentials for this device (revoked or
		// expired): close every path so the running agent fails closed while
		// keeping the TUN open.
		revokedMsg = fmt.Sprintf("bundle seq %d grants this device no entry", seq)
		next = &pathconf.File{Version: pathconf.Version}
	case err != nil:
		err = fmt.Errorf("compile bundle seq %d: %w", seq, err)
		if b.onError != nil {
			b.onError(err)
		}
		return err
	}
	if next == nil {
		err := fmt.Errorf("compile bundle seq %d: empty config", seq)
		if b.onError != nil {
			b.onError(err)
		}
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}

	if err := b.switchToLocked(ctx, next); err != nil {
		if b.closed || b.closing.Load() {
			return errApplierClosed
		}
		err = fmt.Errorf("bundle update: %w", err)
		if b.onError != nil {
			b.onError(err)
		}
		return err
	}
	if b.closed || b.closing.Load() {
		return errApplierClosed
	}
	b.appliedSeq = seq
	if b.onApplied != nil {
		b.onApplied(next, seq, revokedMsg)
	}
	return nil
}

func (b *bundleApplier) switchToLocked(ctx context.Context, next *pathconf.File) error {
	prev := b.live.cur.Load()
	rebuild, _, _ := diffPaths(prev, next)
	b.live.cur.Store(next)
	if err := b.setter.SetPaths(ctx, next.Candidates(), rebuild); err != nil {
		b.live.cur.Store(prev)
		if prev != nil && !b.closed && !b.closing.Load() && ctx.Err() == nil {
			_ = b.setter.SetPaths(ctx, prev.Candidates(), rebuild)
		}
		return err
	}
	return nil
}

// diffPaths lists the paths in next that keep their ID but changed hop
// configuration (and must be rebuilt), plus counts of added and removed IDs.
func diffPaths(prev, next *pathconf.File) (rebuild []path.PathID, added, removed int) {
	var prevPaths []pathconf.Entry
	if prev != nil {
		prevPaths = prev.Paths
	}
	old := make(map[path.PathID]pathconf.Entry, len(prevPaths))
	for _, p := range prevPaths {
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
			o.UDP != p.UDP || o.Warm != p.Warm ||
			!bytes.Equal(o.Outbound, p.Outbound) || !bytes.Equal(o.Inner, p.Inner) {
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

func hasConfiguredAuthorities(stateDir string, now func() time.Time) bool {
	st := enroll.NewStore(stateDir).WithClock(now)
	s, err := st.LoadState()
	if err != nil {
		return false
	}
	return len(st.Authorities(s)) > 0
}

func updaterJitter(interval, override time.Duration) time.Duration {
	if override != 0 {
		return override
	}
	if interval <= 0 || interval >= 2*enroll.DefaultUpdateJitter {
		return 0
	}
	j := interval / 10
	if j <= 0 {
		return -1
	}
	return j
}

func updaterBackoff(interval time.Duration) time.Duration {
	if interval > 0 && interval < enroll.DefaultUpdateBackoff {
		return interval
	}
	return 0
}

func waitGroupTimeout(wg *sync.WaitGroup, timeout time.Duration) {
	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-done:
	case <-timer.C:
	}
}

func (r *Runner) makeManager(stateDir string, fallback []enroll.Channel) *enroll.Manager {
	var mgr *enroll.Manager
	if r.newManager != nil {
		mgr = r.newManager(stateDir)
	} else {
		mgr = enroll.NewManager(stateDir)
	}
	if mgr.Store != nil {
		mgr.Store.WithClock(r.now)
	}
	if len(fallback) > 0 && len(mgr.Fallback) == 0 {
		mgr.Fallback = fallback
	}
	return mgr
}

// ApplyBundle verifies a signed NetworkBundle (CBOR bytes) against the
// enrolled state in StateDir, installs it if newer, and applies it to the
// running agent and engine resolver together. Rejected bundles (bad signature,
// older sequence, wrong network/device) leave the running configuration
// untouched and return an error.
func (r *Runner) ApplyBundle(raw []byte) error {
	if len(raw) == 0 {
		return errors.New("androidvpn: bundle is empty")
	}
	r.mu.Lock()
	if !r.running || r.applier == nil || r.sessionCtx == nil {
		r.mu.Unlock()
		return errors.New("androidvpn: not running")
	}
	if !r.fromBundle {
		r.mu.Unlock()
		return errors.New("androidvpn: bundle updates unavailable in paths file mode")
	}
	ctx := r.sessionCtx
	wg := r.sessionWG
	stateDir := r.stateDir
	applier := r.applier
	wg.Add(1)
	r.mu.Unlock()
	defer wg.Done()

	mgr := r.makeManager(stateDir, nil)
	if _, err := mgr.ImportBytes(ctx, bytes.Clone(raw)); err != nil {
		return err
	}
	active, err := mgr.Store.LoadActiveVerified()
	if err != nil {
		return err
	}
	return applier.apply(ctx, active)
}

// RefreshBundle runs one immediate signed-bundle update round against the
// enrolled authorities (direct, then through the running engine's control
// proxy) and applies any newer verified bundle to the running agent and
// engine resolver together.
func (r *Runner) RefreshBundle() error {
	r.mu.Lock()
	if !r.running || r.applier == nil || r.sessionCtx == nil {
		r.mu.Unlock()
		return errors.New("androidvpn: not running")
	}
	if !r.fromBundle {
		r.mu.Unlock()
		return errors.New("androidvpn: bundle updates unavailable in paths file mode")
	}
	ctx := r.sessionCtx
	wg := r.sessionWG
	stateDir := r.stateDir
	applier := r.applier
	fallback := slices.Clone(r.fallback)
	wg.Add(1)
	r.mu.Unlock()
	defer wg.Done()

	mgr := r.makeManager(stateDir, fallback)
	u := &enroll.Updater{
		Manager: mgr,
		Apply:   applier.apply,
		Applied: applier.applied(),
	}
	return u.Once(ctx)
}

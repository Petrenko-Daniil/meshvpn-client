package enroll

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"
)

// stepClock is a fake UpdaterClock: every After call is reported on
// asked and fires only when the test sends on the returned channel.
type stepClock struct {
	asked chan stepWait
}

type stepWait struct {
	d    time.Duration
	fire chan time.Time
}

func newStepClock() *stepClock { return &stepClock{asked: make(chan stepWait, 1)} }

func (c *stepClock) After(d time.Duration) <-chan time.Time {
	w := stepWait{d: d, fire: make(chan time.Time, 1)}
	c.asked <- w
	return w.fire
}

// applyLog records the seqs an Updater applied.
type applyLog struct {
	mu   sync.Mutex
	seqs []uint64
	err  error
}

func (l *applyLog) apply(_ context.Context, b *ActiveBundle) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.err != nil {
		return l.err
	}
	l.seqs = append(l.seqs, b.Verified.Bundle.Seq)
	return nil
}

func (l *applyLog) get() []uint64 {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]uint64(nil), l.seqs...)
}

func newTestUpdater(mgr *Manager, log *applyLog) *Updater {
	return &Updater{Manager: mgr, Apply: log.apply, Applied: 1, Interval: time.Minute, Jitter: -1, Backoff: time.Second}
}

// TestUpdaterAppliesSeqBump: an authority serves seq 2 → it is installed
// and applied once; the next round is not_modified and applies nothing.
func TestUpdaterAppliesSeqBump(t *testing.T) {
	mgr, _, _, _, _ := enrolledTwoAuthorities(t)
	var applied applyLog
	u := newTestUpdater(mgr, &applied)
	if err := u.Once(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := applied.get(); fmt.Sprint(got) != "[2]" || u.Applied != 2 {
		t.Fatalf("applied %v (Applied=%d), want [2]", got, u.Applied)
	}
	if err := u.Once(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := applied.get(); fmt.Sprint(got) != "[2]" {
		t.Fatalf("second round applied %v", got)
	}
}

// TestUpdaterUsesTunnelChannel: authorities blocked directly → the round
// goes through the fallback (in-process tunnel) channel and still applies.
func TestUpdaterUsesTunnelChannel(t *testing.T) {
	mgr, _, _, _, addrs := enrolledTwoAuthorities(t)
	var dials dialLog
	mgr.Client.DialContext = blocked(&dials, "direct", addrs...)
	mgr.Fallback = []Channel{{Name: ChannelTunnel, Dial: blocked(&dials, "tunnel")}}
	var applied applyLog
	u := newTestUpdater(mgr, &applied)
	if err := u.Once(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := applied.get(); fmt.Sprint(got) != "[2]" {
		t.Fatalf("applied %v, want [2]", got)
	}
}

// TestUpdaterBackoff: a failed round retries after Backoff, doubling up
// to Interval; a good round goes back to Interval.
func TestUpdaterBackoff(t *testing.T) {
	mgr, _, _, _, addrs := enrolledTwoAuthorities(t)
	var dials dialLog
	mgr.Client.DialContext = blocked(&dials, "direct", addrs...)
	var applied applyLog
	u := newTestUpdater(mgr, &applied)
	u.Backoff = 10 * time.Second
	var waits []time.Duration
	for range 5 {
		err := u.Once(context.Background())
		if err == nil {
			t.Fatal("update succeeded with every authority blocked")
		}
		waits = append(waits, u.next(err))
	}
	if got := fmt.Sprint(waits); got != "[10s 20s 40s 1m0s 1m0s]" {
		t.Fatalf("backoff %s", got)
	}
	mgr.Client.DialContext = nil
	err := u.Once(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if d := u.next(err); d != time.Minute {
		t.Fatalf("after success wait %v, want 1m", d)
	}
	if got := applied.get(); fmt.Sprint(got) != "[2]" {
		t.Fatalf("applied %v, want [2]", got)
	}
}

// TestUpdaterRejectedDevice: every authority refuses the device (a
// revoked device or a stale token, HTTP 401/403). The running bundle is
// kept (an unsigned refusal proves nothing) and the updater falls back to
// the normal interval instead of hammering the authorities.
func TestUpdaterRejectedDevice(t *testing.T) {
	mgr, _, _, stubs, _ := enrolledTwoAuthorities(t)
	for _, s := range stubs {
		s.setMode("http_401")
	}
	var applied applyLog
	u := newTestUpdater(mgr, &applied)
	err := u.Once(context.Background())
	if err == nil || !rejected(err) {
		t.Fatalf("err = %v, want an authority refusal", err)
	}
	if d := u.next(err); d != u.Interval {
		t.Fatalf("wait after refusal %v, want %v", d, u.Interval)
	}
	if got := applied.get(); len(got) != 0 {
		t.Fatalf("applied %v", got)
	}
	if rejected(errors.Join(&AuthorityError{HTTPStatus: 401}, errors.New("dial: timeout"))) {
		t.Fatal("a transport failure counted as a refusal")
	}
}

// TestUpdaterApplyFailureRetries: a bundle Apply refuses is offered again
// next round.
func TestUpdaterApplyFailureRetries(t *testing.T) {
	mgr, _, _, _, _ := enrolledTwoAuthorities(t)
	applied := applyLog{err: errors.New("engine refused")}
	u := newTestUpdater(mgr, &applied)
	if err := u.Once(context.Background()); err == nil || u.Applied != 1 {
		t.Fatalf("err = %v Applied = %d", err, u.Applied)
	}
	applied.mu.Lock()
	applied.err = nil
	applied.mu.Unlock()
	if err := u.Once(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := applied.get(); fmt.Sprint(got) != "[2]" || u.Applied != 2 {
		t.Fatalf("applied %v Applied=%d", got, u.Applied)
	}
}

// TestUpdaterPicksUpCLIInstall: `meshvpn bundle update` (another Manager
// on the same state dir) installed seq 2; the daemon's next round is
// not_modified at the authority but applies seq 2 from disk.
func TestUpdaterPicksUpCLIInstall(t *testing.T) {
	mgr, w, _, _, _ := enrolledTwoAuthorities(t)
	cli := NewManager(mgr.Store.Dir())
	cli.Store.WithClock(func() time.Time { return w.baseTime.Add(time.Minute) })
	if res, err := cli.Update(context.Background()); err != nil || res.Seq != 2 {
		t.Fatalf("cli update: %+v %v", res, err)
	}
	var applied applyLog
	u := newTestUpdater(mgr, &applied)
	if err := u.Once(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := applied.get(); fmt.Sprint(got) != "[2]" {
		t.Fatalf("applied %v, want [2]", got)
	}
}

// TestUpdaterRunSchedule drives Run with the fake clock: it waits one
// interval, polls, applies, and stops on cancel.
func TestUpdaterRunSchedule(t *testing.T) {
	mgr, _, _, _, _ := enrolledTwoAuthorities(t)
	var applied applyLog
	u := newTestUpdater(mgr, &applied)
	clk := newStepClock()
	u.Clock = clk
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { u.Run(ctx); close(done) }()

	w := <-clk.asked
	if w.d != time.Minute {
		t.Fatalf("first wait %v, want 1m", w.d)
	}
	if got := applied.get(); len(got) != 0 {
		t.Fatalf("applied before the first round: %v", got)
	}
	w.fire <- time.Time{}
	w = <-clk.asked // the round has finished
	if got := applied.get(); fmt.Sprint(got) != "[2]" || w.d != time.Minute {
		t.Fatalf("after round: applied %v, next wait %v", got, w.d)
	}
	cancel()
	<-done
}

// TestUpdaterAppliesDiskBundleWhenFetchFails: a newer verified bundle
// imported offline (CLI or local API) is applied even when every authority
// is unreachable, while still returning the fetch error for backoff. If
// Apply fails, the next round retries it even while offline.
func TestUpdaterAppliesDiskBundleWhenFetchFails(t *testing.T) {
	mgr, w, pub, _, addrs := enrolledTwoAuthorities(t)
	var dials dialLog
	mgr.Client.DialContext = blocked(&dials, "direct", addrs...)

	b2 := w.makeBundle(t, bundleOpts{seq: 2, devicePub: pub, entryIPByte: 12})
	cli := NewManager(mgr.Store.Dir())
	cli.Store.WithClock(func() time.Time { return w.baseTime.Add(time.Minute) })
	if res, err := cli.ImportBytes(context.Background(), b2); err != nil || res.Seq != 2 {
		t.Fatalf("offline import: %+v %v", res, err)
	}

	applied := applyLog{err: errors.New("engine refused")}
	u := newTestUpdater(mgr, &applied)
	if err := u.Once(context.Background()); err == nil || u.Applied != 1 {
		t.Fatalf("first round: err=%v Applied=%d, want fetch error and Applied=1", err, u.Applied)
	}
	if got := applied.get(); len(got) != 0 {
		t.Fatalf("applied on failing Apply: %v", got)
	}

	applied.mu.Lock()
	applied.err = nil
	applied.mu.Unlock()
	if err := u.Once(context.Background()); err == nil {
		t.Fatal("expected fetch error while authorities are blocked")
	}
	if got := applied.get(); fmt.Sprint(got) != "[2]" || u.Applied != 2 {
		t.Fatalf("applied %v (Applied=%d), want [2]", got, u.Applied)
	}

	// Second round with the same on-disk seq does not re-apply.
	if err := u.Once(context.Background()); err == nil {
		t.Fatal("expected fetch error while authorities are blocked")
	}
	if got := applied.get(); fmt.Sprint(got) != "[2]" {
		t.Fatalf("re-applied on second round: %v", got)
	}
}

// TestUpdaterAppliesDiskBundleWhenRejected: an unsigned 401/403 from every
// authority still preserves the refusal error (so Run keeps the normal
// interval) while applying a newer verified bundle already on disk.
func TestUpdaterAppliesDiskBundleWhenRejected(t *testing.T) {
	mgr, w, pub, stubs, _ := enrolledTwoAuthorities(t)
	for _, s := range stubs {
		s.setMode("http_401")
	}
	b2 := w.makeBundle(t, bundleOpts{seq: 2, devicePub: pub, entryIPByte: 12})
	cli := NewManager(mgr.Store.Dir())
	cli.Store.WithClock(func() time.Time { return w.baseTime.Add(time.Minute) })
	if res, err := cli.ImportBytes(context.Background(), b2); err != nil || res.Seq != 2 {
		t.Fatalf("offline import: %+v %v", res, err)
	}

	var applied applyLog
	u := newTestUpdater(mgr, &applied)
	err := u.Once(context.Background())
	if err == nil || !rejected(err) {
		t.Fatalf("err = %v, want authority refusal", err)
	}
	if d := u.next(err); d != u.Interval {
		t.Fatalf("wait after refusal %v, want %v", d, u.Interval)
	}
	if got := applied.get(); fmt.Sprint(got) != "[2]" || u.Applied != 2 {
		t.Fatalf("applied %v (Applied=%d), want [2]", got, u.Applied)
	}
}

// TestUpdaterRejectsOlderOrUnverifiedDiskBundleWhenFetchFails verifies that
// offline fallback never applies a tampered/unverified bundle, a bundle
// rolled back behind state.json, or a bundle older than u.Applied (whether
// fetch fails or returns not_modified at the older seq).
func TestUpdaterRejectsOlderOrUnverifiedDiskBundleWhenFetchFails(t *testing.T) {
	t.Run("unverified_bundle", func(t *testing.T) {
		mgr, w, pub, _, addrs := enrolledTwoAuthorities(t)
		var dials dialLog
		mgr.Client.DialContext = blocked(&dials, "direct", addrs...)

		bad := w.makeBundle(t, bundleOpts{seq: 2, devicePub: pub, entryIPByte: 12})
		bad[len(bad)-1] ^= 0xff
		if err := writeFileAtomic(mgr.Store.BundlePath(), bad, filePerm); err != nil {
			t.Fatal(err)
		}

		var applied applyLog
		u := newTestUpdater(mgr, &applied)
		if err := u.Once(context.Background()); err == nil {
			t.Fatal("expected fetch error")
		}
		if got := applied.get(); len(got) != 0 || u.Applied != 1 {
			t.Fatalf("applied unverified bundle: %v (Applied=%d)", got, u.Applied)
		}
	})

	t.Run("older_than_state", func(t *testing.T) {
		mgr, w, pub, _, addrs := enrolledTwoAuthorities(t)
		raw1, err := mgr.Store.LoadActiveBundleRaw()
		if err != nil {
			t.Fatal(err)
		}
		b2 := w.makeBundle(t, bundleOpts{seq: 2, devicePub: pub, entryIPByte: 12})
		cli := NewManager(mgr.Store.Dir())
		cli.Store.WithClock(func() time.Time { return w.baseTime.Add(time.Minute) })
		if _, err := cli.ImportBytes(context.Background(), b2); err != nil {
			t.Fatal(err)
		}
		// Roll back bundle.cbor to seq 1 while state.json is at seq 2.
		if err := writeFileAtomic(mgr.Store.BundlePath(), raw1, filePerm); err != nil {
			t.Fatal(err)
		}
		var dials dialLog
		mgr.Client.DialContext = blocked(&dials, "direct", addrs...)

		var applied applyLog
		u := newTestUpdater(mgr, &applied)
		if err := u.Once(context.Background()); err == nil {
			t.Fatal("expected fetch error")
		}
		if got := applied.get(); len(got) != 0 || u.Applied != 1 {
			t.Fatalf("applied rolled-back bundle: %v (Applied=%d)", got, u.Applied)
		}
	})

	t.Run("older_than_applied_fetch_failed", func(t *testing.T) {
		mgr, _, _, _, addrs := enrolledTwoAuthorities(t)
		var dials dialLog
		mgr.Client.DialContext = blocked(&dials, "direct", addrs...)

		var applied applyLog
		u := newTestUpdater(mgr, &applied)
		u.Applied = 2 // running seq 2 while both state.json and bundle.cbor are at seq 1
		if err := u.Once(context.Background()); err == nil {
			t.Fatal("expected fetch error")
		}
		if got := applied.get(); len(got) != 0 || u.Applied != 2 {
			t.Fatalf("rolled back running bundle: %v (Applied=%d)", got, u.Applied)
		}
	})

	t.Run("older_than_applied_fetch_succeeded", func(t *testing.T) {
		mgr, _, _, stubs, _ := enrolledTwoAuthorities(t)
		b1, err := mgr.Store.LoadActiveBundleRaw()
		if err != nil {
			t.Fatal(err)
		}
		for _, s := range stubs {
			s.setBundle(b1, 1, 0x01)
		}

		var applied applyLog
		u := newTestUpdater(mgr, &applied)
		u.Applied = 2 // running seq 2 while authority and disk are at seq 1
		if err := u.Once(context.Background()); err != nil {
			t.Fatal(err)
		}
		if got := applied.get(); len(got) != 0 || u.Applied != 2 {
			t.Fatalf("rolled back running bundle: %v (Applied=%d)", got, u.Applied)
		}
	})
}

package enroll

import (
	"context"
	"errors"
	"log/slog"
	"math/rand/v2"
	"net/http"
	"time"
)

// Background update defaults (issue #19). Devices poll GetBundle every
// 5 min while connected (spec/proto/authority/README.md §4.4), within the
// per-device rate limit of §6.2 (30 req/min).
const (
	DefaultUpdateInterval = 5 * time.Minute
	DefaultUpdateJitter   = 30 * time.Second
	DefaultUpdateBackoff  = 15 * time.Second
	DefaultUpdateRound    = 3 * time.Minute
)

// UpdaterClock is the time source of an Updater (injected for tests).
type UpdaterClock interface {
	After(d time.Duration) <-chan time.Time
}

type systemClock struct{}

func (systemClock) After(d time.Duration) <-chan time.Time { return time.After(d) }

// Updater keeps the bundle of a running client fresh (issue #19): it
// calls Manager.Update every Interval (± Jitter) with the Manager's
// fallback channels (in-process: the engine's own tunnel), and whenever
// the active bundle on disk differs from the one the client runs, hands
// the verified bundle to Apply. A failed round is retried after
// Backoff, doubling up to Interval. Apply also picks up a bundle that
// `meshvpn bundle update` installed meanwhile (the state directory lock,
// Store.Lock, keeps the two writers apart).
type Updater struct {
	Manager *Manager
	// Apply puts a new verified bundle into service. An error keeps the
	// running configuration; the same bundle is offered again next round.
	Apply func(ctx context.Context, b *ActiveBundle) error
	// Applied is the seq of the bundle the client started with (0:
	// unknown, the first round applies whatever is active).
	Applied uint64

	Interval time.Duration // default DefaultUpdateInterval
	Jitter   time.Duration // default DefaultUpdateJitter; negative disables
	Backoff  time.Duration // first retry after a failure; default DefaultUpdateBackoff
	// Round bounds one Update call (all authorities over all channels).
	Round time.Duration // default DefaultUpdateRound
	Clock UpdaterClock  // default: the wall clock
	Log   *slog.Logger  // default: discard

	failures int
}

func (u *Updater) defaults() {
	if u.Interval <= 0 {
		u.Interval = DefaultUpdateInterval
	}
	if u.Jitter == 0 {
		u.Jitter = DefaultUpdateJitter
	}
	if u.Backoff <= 0 {
		u.Backoff = DefaultUpdateBackoff
	}
	if u.Round <= 0 {
		u.Round = DefaultUpdateRound
	}
	if u.Clock == nil {
		u.Clock = systemClock{}
	}
	if u.Log == nil {
		u.Log = slog.New(slog.DiscardHandler)
	}
}

// Run polls until ctx ends. The first round starts after one interval:
// the client has just loaded the active bundle.
func (u *Updater) Run(ctx context.Context) {
	u.defaults()
	wait := u.next(nil)
	for {
		select {
		case <-ctx.Done():
			return
		case <-u.Clock.After(wait):
		}
		wait = u.next(u.Once(ctx))
	}
}

const channelDisk = "disk"

// Once runs one update round: fetch (direct, then fallbacks), then apply
// the active bundle if it is newer than the running one. A newer verified
// bundle already on disk (for example imported offline via CLI or local API)
// is applied even when every authority fails; the fetch error is still
// returned so Run keeps retrying the authorities.
func (u *Updater) Once(ctx context.Context) error {
	u.defaults()
	rctx, cancel := context.WithTimeout(ctx, u.Round)
	res, err := u.Manager.Update(rctx)
	cancel()
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		attrs := []any{"err", err.Error()}
		if rejected(err) {
			// Every authority refused the device (401/403): revoked or a
			// stale bundle_token. An unsigned refusal does not stop the
			// client; a signed bundle without our credentials does (Apply).
			attrs = append(attrs, "hint", "device revoked or bundle token rejected")
		}
		u.Log.Warn("bundle update failed", attrs...)
		_ = u.applyActive(ctx, channelDisk)
		return err
	}
	u.Log.Info("bundle update", "status", string(res.Status), "seq", res.Seq,
		"channel", res.Channel, "authority", res.AuthorityURL)
	if u.Applied > 0 && res.Seq == u.Applied {
		return nil
	}
	return u.applyActive(ctx, res.Channel)
}

// applyActive loads and verifies the active bundle on disk and hands it to
// Apply if it is newer than u.Applied (or any active bundle when u.Applied
// is 0). Bundles older than or equal to u.Applied are never applied.
func (u *Updater) applyActive(ctx context.Context, channel string) error {
	active, err := u.Manager.Store.LoadActiveVerified()
	if err != nil {
		u.Log.Error("active bundle unreadable; the running configuration stays", "err", err.Error())
		return err
	}
	seq := active.Verified.Bundle.Seq
	if u.Applied > 0 && seq <= u.Applied {
		if seq < u.Applied {
			u.Log.Warn("active bundle is older than the running bundle; keeping running configuration",
				"seq", seq, "applied_seq", u.Applied)
		}
		return nil
	}
	if err := u.Apply(ctx, active); err != nil {
		u.Log.Error("bundle not applied; the running configuration stays", "seq", seq, "err", err.Error())
		return err
	}
	u.Log.Info("bundle applied", "seq", seq, "previous_seq", u.Applied, "channel", channel)
	u.Applied = seq
	return nil
}

// next returns the wait before the next round after a round that ended
// with err (nil also before the first round).
func (u *Updater) next(err error) time.Duration {
	if err == nil {
		u.failures = 0
		d := u.Interval
		if u.Jitter > 0 {
			d += time.Duration(rand.Int64N(int64(2*u.Jitter)+1)) - u.Jitter //nolint:gosec // schedule jitter, not a secret
		}
		return d
	}
	u.failures++
	if rejected(err) {
		return u.Interval
	}
	d := u.Backoff
	for i := 1; i < u.failures && d < u.Interval; i++ {
		d *= 2
	}
	return min(d, u.Interval)
}

// rejected reports whether err holds only authority refusals of the
// device itself (HTTP 401/403), no transport or server failures.
func rejected(err error) bool {
	var seen bool
	var walk func(error) bool
	walk = func(e error) bool {
		if ae, ok := e.(*AuthorityError); ok { //nolint:errorlint // walks the error tree itself to check every leaf
			seen = seen || ae.HTTPStatus == http.StatusUnauthorized || ae.HTTPStatus == http.StatusForbidden
			return ae.HTTPStatus == http.StatusUnauthorized || ae.HTTPStatus == http.StatusForbidden
		}
		if j, ok := e.(interface{ Unwrap() []error }); ok {
			for _, x := range j.Unwrap() {
				if !walk(x) {
					return false
				}
			}
			return true
		}
		if w := errors.Unwrap(e); w != nil {
			return walk(w)
		}
		return false
	}
	return walk(err) && seen
}

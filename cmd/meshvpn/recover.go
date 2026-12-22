package main

import (
	"context"
	"log/slog"
	"time"

	"meshvpn.local/client/platform"
	"meshvpn.local/client/telemetry"
)

const (
	defaultRecoverPollInterval = 2 * time.Second
	recoverBackoffInit         = 1 * time.Second
	recoverBackoffMax          = 15 * time.Second
	recoverErrorPrefix         = "network recovery: "
)

type netRecovererSetup struct {
	poll     func() (platform.Gateway, error)
	recover  func(ctx context.Context) error
	interval time.Duration
	timeout  time.Duration
	status   *statusWriter
	log      *slog.Logger
}

// netRecoverer watches the host's physical default gateway and clock jumps
// (suspend/resume) and re-installs server bypass routes and DNS while keeping
// the kill switch armed.
type netRecoverer struct {
	poll        func() (platform.Gateway, error)
	recover     func(ctx context.Context) error
	clock       telemetry.Clock
	sleep       *telemetry.SleepDetector
	log         *slog.Logger
	status      *statusWriter
	timeout     time.Duration
	onRecovered func(reason string)

	hasLast       bool
	last          platform.Gateway
	needRecover   bool
	lastReason    string
	retryDelay    time.Duration
	nextRetryMono time.Duration
}

func (r *netRecoverer) step(ctx context.Context) {
	if ctx.Err() != nil {
		return
	}
	nowWall := r.clock.Now()
	nowMono := r.clock.Mono()

	if ev, slept := r.sleep.Check(nowWall, nowMono); slept {
		r.log.Info("sleep/resume detected; scheduling network recovery", "gap", ev.Gap.String())
		r.needRecover = true
		r.lastReason = "sleep_resume"
		r.retryDelay = 0
		r.nextRetryMono = 0
	}

	gw, err := r.poll()
	if err != nil {
		r.log.Debug("gateway poll failed", "err", err.Error())
	} else if !r.hasLast {
		r.hasLast = true
		r.last = gw
	} else if gw != r.last {
		if !gw.Present {
			r.log.Info("default gateway lost; kill switch stays armed", "old_iface", r.last.Iface)
			r.last = gw
			if !r.needRecover {
				r.needRecover = true
				r.lastReason = "gateway_lost"
			}
			r.retryDelay = 0
			r.nextRetryMono = 0
		} else {
			reason := "gateway_changed"
			if !r.last.Present {
				reason = "gateway_restored"
			}
			if r.lastReason == "sleep_resume" && r.needRecover {
				reason = "sleep_resume"
			}
			r.log.Info("default gateway changed; scheduling network recovery",
				"reason", reason,
				"old_iface", r.last.Iface,
				"new_iface", gw.Iface,
				"nexthop_changed", gw.NextHop != r.last.NextHop,
				"old_metric", r.last.Metric,
				"new_metric", gw.Metric,
			)
			r.last = gw
			r.needRecover = true
			r.lastReason = reason
			r.retryDelay = 0
			r.nextRetryMono = 0
		}
	}

	if !r.needRecover || !r.last.Present {
		return
	}
	if r.retryDelay > 0 && nowMono < r.nextRetryMono {
		return
	}

	timeout := r.timeout
	if timeout <= 0 {
		timeout = sysTimeout
	}
	rctx, cancel := context.WithTimeout(ctx, timeout)
	err = r.recover(rctx)
	cancel()
	if err != nil {
		if ctx.Err() != nil {
			return
		}
		if r.retryDelay == 0 {
			r.retryDelay = recoverBackoffInit
		} else {
			r.retryDelay *= 2
			if r.retryDelay > recoverBackoffMax {
				r.retryDelay = recoverBackoffMax
			}
		}
		r.nextRetryMono = nowMono + r.retryDelay
		r.status.setError(recoverErrorPrefix + err.Error())
		r.log.Warn("network recovery failed; kill switch stays armed",
			"reason", r.lastReason, "retry_in", r.retryDelay.String(), "err", err.Error())
		return
	}
	reason := r.lastReason
	r.needRecover = false
	r.lastReason = ""
	r.retryDelay = 0
	r.nextRetryMono = 0
	r.status.clearErrorPrefix(recoverErrorPrefix)
	r.log.Info("network recovery succeeded", "reason", reason)
	if r.onRecovered != nil {
		r.onRecovered(reason)
	}
}

// startNetRecoverer starts the background gateway/sleep recovery loop. The
// returned stop cancels any in-flight recovery and waits for the goroutine to
// exit so Detach and Unlock never race with Recover.
func startNetRecoverer(cfg netRecovererSetup) func() {
	if cfg.poll == nil || cfg.recover == nil {
		return func() {}
	}
	interval := cfg.interval
	if interval <= 0 {
		interval = defaultRecoverPollInterval
	}
	timeout := cfg.timeout
	if timeout <= 0 {
		timeout = sysTimeout
	}
	r := &netRecoverer{
		poll:    cfg.poll,
		recover: cfg.recover,
		clock:   telemetry.NewSystemClock(),
		sleep:   telemetry.NewSleepDetector(interval),
		log:     cfg.log,
		status:  cfg.status,
		timeout: timeout,
	}
	ctx, cancel := context.WithCancel(context.Background())
	// Seed baseline synchronously before entering the loop.
	r.step(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		t := time.NewTicker(interval)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				r.step(ctx)
			}
		}
	}()
	return func() {
		cancel()
		<-done
	}
}

package main

import (
	"context"
	"log/slog"
	"sync"
	"time"
)

// lanPollInterval is how often `--lan auto` re-reads the interface
// addresses. The gateway watcher is not enough: an address can change while
// the gateway does not.
const lanPollInterval = 2 * time.Second

// startLANWatcher calls refresh every interval until the returned stop,
// which waits for a call in flight. A nil refresh starts nothing.
func startLANWatcher(refresh func(context.Context) error, every, timeout time.Duration, log *slog.Logger) (stop func()) {
	if refresh == nil {
		return func() {}
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		t := time.NewTicker(every)
		defer t.Stop()
		last := ""
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
			}
			c, end := context.WithTimeout(ctx, timeout)
			err := refresh(c)
			end()
			// One line per distinct failure, not one per tick.
			msg := ""
			if err != nil {
				msg = err.Error()
			}
			if msg != "" && msg != last && ctx.Err() == nil {
				log.Warn("LAN refresh failed; SSH from a new subnet stays cut until it succeeds", "err", msg)
			}
			last = msg
		}
	}()
	var once sync.Once
	return func() {
		once.Do(func() {
			cancel()
			<-done
		})
	}
}

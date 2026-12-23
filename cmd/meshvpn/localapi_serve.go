//go:build linux || windows

package main

import (
	"log/slog"
	"net"
	"sync"

	"meshvpn.local/client/localapi"
	spec "meshvpn.local/spec/localapi"
)

// serveLocalAPI serves the ADR-0039 API on ln, backed by sw, and returns the
// function that stops it. Failures are logged and never break the VPN.
func serveLocalAPI(sw *statusWriter, ctl localapi.Controller, log *slog.Logger, ln net.Listener, peer localapi.PeerFunc, auth localapi.AuthPolicy, endpoint string) func() {
	// A controller that cannot import leaves `import` unsupported.
	imp, _ := ctl.(localapi.Importer)
	srv, err := localapi.NewServer(ln, localapi.Config{
		Peer: peer,
		Auth: auth,
		Status: func() spec.StatusReport {
			return sw.snapshot().toLocalAPI()
		},
		Control: ctl,
		Import:  imp,
		Logger:  log,
	})
	if err != nil {
		_ = ln.Close()
		if log != nil {
			log.Warn("local api server init failed; continuing without local api", "err", err.Error())
		}
		return func() {}
	}

	sw.setEvents(srv)
	done := make(chan struct{})
	go func() {
		defer close(done)
		if err := srv.Serve(); err != nil && log != nil {
			log.Warn("local api server stopped with error", "err", err.Error())
		}
	}()
	if log != nil {
		log.Info("local api listening", "endpoint", endpoint)
	}

	var once sync.Once
	return func() {
		once.Do(func() {
			sw.setEvents(nil)
			if err := srv.Close(); err != nil && log != nil {
				log.Warn("local api close failed", "err", err.Error())
			}
			<-done
		})
	}
}

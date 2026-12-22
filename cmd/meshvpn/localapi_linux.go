//go:build linux

package main

import (
	"log/slog"
	"net"
	"sync"

	"meshvpn.local/client/localapi"
	linuxlocalapi "meshvpn.local/client/platform/linux/localapi"
	spec "meshvpn.local/spec/localapi"
)

// startLocalAPI starts the ADR-0039 Unix socket listener backed by sw.
// A failure to open the socket is logged as a warning and never breaks the VPN.
func startLocalAPI(sw *statusWriter, log *slog.Logger) func() {
	noop := func() {}
	ln, err := linuxlocalapi.Listen(linuxlocalapi.DefaultConfig())
	if err != nil {
		if log != nil {
			log.Warn("local api socket unavailable; continuing without local api", "err", err.Error())
		}
		return noop
	}
	gid, hasGID := ln.GroupID()
	auth := localapi.AuthPolicy{
		AllowRoot:    true,
		LookupGroups: linuxlocalapi.LookupUserGroups,
	}
	if hasGID {
		auth.AllowedGIDs = []uint32{gid}
	}
	srv, err := localapi.NewServer(ln, localapi.Config{
		Peer: func(c net.Conn) (localapi.Peer, error) {
			cred, err := linuxlocalapi.PeerCred(c)
			if err != nil {
				return localapi.Peer{}, err
			}
			return localapi.Peer{PID: cred.PID, UID: cred.UID, GID: cred.GID}, nil
		},
		Auth: auth,
		Status: func() spec.StatusReport {
			return sw.snapshot().toLocalAPI()
		},
		Logger: log,
	})
	if err != nil {
		_ = ln.Close()
		if log != nil {
			log.Warn("local api server init failed; continuing without local api", "err", err.Error())
		}
		return noop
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
		log.Info("local api listening", "socket", ln.Path())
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

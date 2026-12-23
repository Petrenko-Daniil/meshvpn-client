//go:build linux

package main

import (
	"log/slog"
	"net"

	"meshvpn.local/client/localapi"
	linuxlocalapi "meshvpn.local/client/platform/linux/localapi"
)

// startLocalAPI starts the ADR-0039 Unix socket listener backed by sw.
// A failure to open the socket is logged as a warning and never breaks the VPN.
func startLocalAPI(sw *statusWriter, ctl localapi.Controller, log *slog.Logger) func() {
	ln, err := linuxlocalapi.Listen(linuxlocalapi.DefaultConfig())
	if err != nil {
		if log != nil {
			log.Warn("local api socket unavailable; continuing without local api", "err", err.Error())
		}
		return func() {}
	}
	gid, hasGID := ln.GroupID()
	auth := localapi.AuthPolicy{
		AllowRoot:    true,
		LookupGroups: linuxlocalapi.LookupUserGroups,
	}
	if hasGID {
		auth.AllowedGIDs = []uint32{gid}
	}
	peer := func(c net.Conn) (localapi.Peer, error) {
		cred, err := linuxlocalapi.PeerCred(c)
		if err != nil {
			return localapi.Peer{}, err
		}
		return localapi.Peer{PID: cred.PID, UID: cred.UID, GID: cred.GID}, nil
	}
	return serveLocalAPI(sw, ctl, log, ln, peer, auth, ln.Path())
}

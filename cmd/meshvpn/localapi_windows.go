//go:build windows

package main

import (
	"fmt"
	"io"
	"log/slog"
	"path/filepath"

	"meshvpn.local/client/localapi"
	winlocalapi "meshvpn.local/client/platform/windows/localapi"
)

// startLocalAPI starts the ADR-0039 named-pipe listener backed by sw, for both
// console `up` and the service. A failure to open the pipe is logged as a
// warning and never breaks the VPN.
func startLocalAPI(sw *statusWriter, ctl localapi.Controller, log *slog.Logger) func() {
	operator, err := winlocalapi.ReadOperatorSID(filepath.Join(dataDir(), winlocalapi.OperatorSIDFile))
	if err != nil && log != nil {
		log.Warn("local api operator record ignored; only administrators may connect", "err", err.Error())
	}
	cfg := winlocalapi.DefaultConfig(operator)
	cfg.Logger = log
	ln, err := winlocalapi.Listen(cfg)
	if err != nil {
		if log != nil {
			log.Warn("local api pipe unavailable; continuing without local api", "err", err.Error())
		}
		return func() {}
	}
	return serveLocalAPI(sw, ctl, log, ln, winlocalapi.PeerOf, winlocalapi.AuthPolicy(), ln.Path())
}

// recordIPCOperator records the installing user as the one non-administrator
// principal of the local API (ADR-0039 §12 D2). An install run by a service
// account such as SYSTEM keeps the earlier record. Failure only warns.
func recordIPCOperator(data string, stderr io.Writer) {
	sid, err := winlocalapi.CurrentUserSID()
	if err == nil && winlocalapi.ValidateOperatorSID(sid) != nil {
		return
	}
	if err == nil {
		err = winlocalapi.WriteOperatorSID(filepath.Join(data, winlocalapi.OperatorSIDFile), sid)
	}
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "warning: the desktop app will need administrator rights: %v\n", err)
	}
}

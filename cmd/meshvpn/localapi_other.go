//go:build !linux && !windows

package main

import (
	"log/slog"

	"meshvpn.local/client/localapi"
)

func startLocalAPI(*statusWriter, localapi.Controller, *slog.Logger) func() {
	return func() {}
}

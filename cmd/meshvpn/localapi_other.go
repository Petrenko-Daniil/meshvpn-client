//go:build !linux && !windows

package main

import "log/slog"

func startLocalAPI(*statusWriter, *slog.Logger) func() {
	return func() {}
}

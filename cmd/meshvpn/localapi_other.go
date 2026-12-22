//go:build !linux

package main

import "log/slog"

func startLocalAPI(*statusWriter, *slog.Logger) func() {
	return func() {}
}

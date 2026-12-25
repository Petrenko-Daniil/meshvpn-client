//go:build !windows

package netcfg

import (
	"context"

	"meshvpn.local/client/platform/linux/sysexec"
)

func isExecRunner(sysexec.Runner) bool { return false }

func deleteRouteNative(context.Context, Route) error { return nil }

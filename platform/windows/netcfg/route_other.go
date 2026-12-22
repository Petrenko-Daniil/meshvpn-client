//go:build !windows

package netcfg

import "meshvpn.local/client/platform/linux/sysexec"

func isExecRunner(sysexec.Runner) bool { return false }

func deleteRouteNative(Route) error { return nil }

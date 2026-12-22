//go:build linux && !android

package telemetry

import "os"

func defaultRoutePoller(ignoreIface string) func() (NetState, error) {
	return func() (NetState, error) {
		f, err := os.Open("/proc/net/route")
		if err != nil {
			return NetState{}, err
		}
		defer func() { _ = f.Close() }()
		return ParseProcNetRoute(f, ignoreIface)
	}
}

//go:build !linux

package telemetry

func defaultRoutePoller(string) func() (NetState, error) {
	return nil
}

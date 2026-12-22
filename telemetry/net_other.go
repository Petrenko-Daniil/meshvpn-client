//go:build !linux || android

package telemetry

func defaultRoutePoller(string) func() (NetState, error) {
	return nil
}

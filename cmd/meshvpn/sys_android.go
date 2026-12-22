//go:build android

package main

import (
	"context"
	"errors"
	"flag"
	"io"
	"log/slog"
	"net/netip"

	"meshvpn.local/client/pathconf"
)

func defaultPathsFile() string { return "paths.json" }

func systemSupported() bool { return false }

// sysFlags are stubbed on Android: system-wide tunneling needs VpnService,
// and Linux ip/nft/resolvectl commands must never be invoked here.
type sysFlags struct {
	tun *string
	geo geoFlags
}

func addSysFlags(fs *flag.FlagSet) *sysFlags {
	return &sysFlags{
		tun: fs.String("tun", "mvtun0", "TUN interface name (unused on Android until VpnService is implemented)"),
		geo: addGeoFlagsDefault(fs, false),
	}
}

func (f *sysFlags) validate() error { return nil }

func (f *sysFlags) tunName() string { return *f.tun }

func (f *sysFlags) newSystem([]pathconf.Endpoint, []netip.Prefix, bool, *slog.Logger) (*upSystem, error) {
	return nil, errors.New("up is not supported on android yet (requires VpnService)")
}

func (f *sysFlags) down(context.Context) error {
	return errors.New("down is not supported on android yet (requires VpnService)")
}

func bootKillSwitchRecovery(string) (string, string, bool) { return "", "", false }

func cleanupBootState(string) error { return nil }

func isSystemStopping(context.Context) bool { return false }

func runAsService([]string) (bool, int) { return false, 0 }

func cmdService([]string, io.Writer) error {
	return errors.New("service mode is Windows-only")
}

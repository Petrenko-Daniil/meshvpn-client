//go:build !windows

package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/netip"
	"runtime"

	"meshvpn.local/client/pathconf"
	"meshvpn.local/client/platform/linux/killswitch"
	"meshvpn.local/client/platform/linux/session"
	"meshvpn.local/client/platform/linux/sysexec"
)

// DefaultPathsFile is where the systemd unit's `meshvpn up` reads paths
// (ConfigurationDirectory=meshvpn).
const DefaultPathsFile = "/etc/meshvpn/paths.json"

func defaultPathsFile() string { return DefaultPathsFile }

func systemSupported() bool { return runtime.GOOS == "linux" }

// sysFlags are the Linux session flags of `up` and `down`.
type sysFlags struct {
	tun  *string
	mark *uint
	geo  geoFlags
}

func addSysFlags(fs *flag.FlagSet) *sysFlags {
	return &sysFlags{
		tun:  fs.String("tun", session.DefaultTUN, "TUN interface name"),
		mark: fs.Uint("mark", session.DefaultMark, "fwmark of the engine's outer sockets (also the routing table and rule priority)"),
		geo:  addGeoFlags(fs),
	}
}

func (f *sysFlags) validate() error {
	if *f.mark == 0 || *f.mark > 0xffffffff {
		return errors.New("--mark must be a non-zero 32-bit value")
	}
	return nil
}

func (f *sysFlags) tunName() string { return *f.tun }

func (f *sysFlags) newSystem(eps []pathconf.Endpoint, lan []netip.Prefix, inbound bool, log *slog.Logger) (*upSystem, error) {
	scfg := session.Config{
		TUN:            *f.tun,
		Mark:           uint32(*f.mark), //nolint:gosec // range checked by validate
		Endpoints:      killswitchEndpoints(eps),
		LAN:            lan,
		InboundReplies: inbound,
		// The paths carry no IPv6 yet (fixture and v0 configs are IPv4):
		// block it rather than let it pass outside the tunnel.
		IPv6: killswitch.IPv6Block,
	}.WithDefaults()
	geo, err := setupGeo(f.geo, scfg.Mark, scfg.IPv6 == killswitch.IPv6Tunnel, log)
	if err != nil {
		return nil, err
	}
	geo.session(&scfg)
	s := &session.Session{Runner: sysexec.Exec{}, Config: scfg}
	return &upSystem{
		Session:  s,
		tun:      scfg.TUN,
		tunAddr:  scfg.TUNAddr,
		mark:     scfg.Mark,
		ipv4Only: scfg.IPv6 == killswitch.IPv6Block,
		lockAttrs: []any{"table", killswitch.DefaultTable, "endpoints", len(scfg.Endpoints),
			"lan", fmt.Sprint(scfg.LAN), "ipv6", "block"},
		dnsMode: func() string { return s.DNSMode.String() },
		geo:     geo,
	}, nil
}

func (f *sysFlags) down(ctx context.Context) error {
	return session.Down(ctx, sysexec.Exec{}, session.Config{TUN: *f.tun, Mark: uint32(*f.mark)}) //nolint:gosec // range checked by validate
}

func killswitchEndpoints(eps []pathconf.Endpoint) []killswitch.Endpoint {
	out := make([]killswitch.Endpoint, len(eps))
	for i, e := range eps {
		out[i] = killswitch.Endpoint{Addr: e.Addr, Port: e.Port, Proto: killswitch.Proto(e.Proto)}
	}
	return out
}

// runAsService: only Windows has a service mode in the binary; Linux uses
// the systemd unit (client/packaging/systemd).
func runAsService([]string) (bool, int) { return false, 0 }

func cmdService([]string, io.Writer) error {
	return fmt.Errorf("service mode is Windows-only; on %s use the systemd unit in client/packaging/systemd", runtime.GOOS)
}

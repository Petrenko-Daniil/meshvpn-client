//go:build windows

package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"

	"meshvpn.local/client/pathconf"
	"meshvpn.local/client/platform/linux/sysexec"
	"meshvpn.local/client/platform/windows/netcfg"
	winsession "meshvpn.local/client/platform/windows/session"
	"meshvpn.local/client/platform/windows/wfp"
)

// dataDir holds paths.json, the route state file and the service log.
func dataDir() string {
	pd := os.Getenv("ProgramData")
	if pd == "" {
		pd = `C:\ProgramData`
	}
	return filepath.Join(pd, "MeshVPN")
}

func defaultPathsFile() string { return filepath.Join(dataDir(), "paths.json") }

func systemSupported() bool { return true }

// sysFlags are the Windows session flags of `up` and `down`.
type sysFlags struct {
	tun   *string
	state *string
	geo   geoFlags
}

func addSysFlags(fs *flag.FlagSet) *sysFlags {
	return &sysFlags{
		tun:   fs.String("tun", winsession.DefaultTUN, "TUN (wintun adapter) name"),
		state: fs.String("state", filepath.Join(dataDir(), "routes.json"), "file recording the host routes `up` added (read by `down`)"),
		// Accepted for a shared command line, off by default: geo-split
		// needs a per-socket mark for its direct sockets, which Windows
		// lacks (docs/CLIENT.md §11.5).
		geo: addGeoFlagsDefault(fs, false),
	}
}

func (f *sysFlags) validate() error { return nil }

func (f *sysFlags) tunName() string { return *f.tun }

func (f *sysFlags) newSystem(eps []pathconf.Endpoint, lan []netip.Prefix, inbound bool, _ *slog.Logger) (*upSystem, error) {
	if *f.geo.enabled {
		return nil, errors.New("geo-split is not yet supported on Windows (drop --geo-split or pass --geo-split=false)")
	}
	exe, err := os.Executable()
	if err != nil {
		return nil, fmt.Errorf("own executable path (for the kill switch): %w", err)
	}
	if p, err := filepath.EvalSymlinks(exe); err == nil {
		exe = p
	}
	wep := make([]wfp.Endpoint, len(eps))
	for i, e := range eps {
		wep[i] = wfp.Endpoint{Addr: e.Addr, Port: e.Port, Proto: e.Proto}
	}
	cfg := winsession.Config{
		TUN:            *f.tun,
		App:            exe,
		Endpoints:      wep,
		LAN:            lan,
		InboundReplies: inbound,
		// The paths carry no IPv6 yet: block it, as on Linux.
		IPv6Tunnel: false,
		StateFile:  *f.state,
	}.WithDefaults()
	s := &winsession.Session{Runner: sysexec.Exec{}, Firewall: wfp.Firewall{}, Interfaces: netcfg.Interfaces, Config: cfg}
	return &upSystem{
		Session:  s,
		tun:      cfg.TUN,
		tunAddr:  cfg.TUNAddr,
		ipv4Only: !cfg.IPv6Tunnel,
		lockAttrs: []any{"wfp_provider", wfp.ProviderKey.String(), "endpoints", len(cfg.Endpoints),
			"lan", fmt.Sprint(cfg.LAN), "ipv6", "block"},
		dnsMode: func() string { return "interface " + cfg.DNSAddr.String() },
	}, nil
}

func (f *sysFlags) down(ctx context.Context) error {
	return winsession.Down(ctx, sysexec.Exec{}, wfp.Firewall{}, *f.state)
}

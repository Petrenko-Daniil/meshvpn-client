//go:build windows

package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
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
	// monitorApp (--monitor-app, opt-in, empty = off) is the absolute
	// path of an external measurement service's executable (meshmon,
	// issue #9). The kill switch permits that executable everywhere
	// (DNS and IPv6 included) in the same WFP transaction as its blocks;
	// the service binds its sockets to the physical adapter
	// (IP_UNICAST_IF) so they bypass the tunnel routes. Installing WFP
	// filters already needs administrator rights.
	monitorApp *string
}

func addSysFlags(fs *flag.FlagSet) *sysFlags {
	return &sysFlags{
		tun:   fs.String("tun", winsession.DefaultTUN, "TUN (wintun adapter) name"),
		state: fs.String("state", filepath.Join(dataDir(), "routes.json"), "file recording the host routes `up` added (read by `down`)"),
		// Accepted for a shared command line, off by default: geo-split
		// needs a per-socket mark for its direct sockets, which Windows
		// lacks (docs/CLIENT.md §11.5).
		geo: addGeoFlagsDefault(fs, false),
		monitorApp: fs.String("monitor-app", "", "absolute path of an external measurement service's executable that the kill switch "+
			"lets through unrestricted; empty (default) disables the exemption"),
	}
}

func (f *sysFlags) validate() error {
	p := *f.monitorApp
	if p == "" {
		return nil
	}
	if !filepath.IsAbs(p) {
		return fmt.Errorf("--monitor-app %q must be an absolute path", p)
	}
	// WFP resolves the app id from the file: a missing file would fail
	// the kill switch, so refuse it before anything changes on the host.
	st, err := os.Stat(p)
	if err != nil {
		return fmt.Errorf("--monitor-app: %w", err)
	}
	if !st.Mode().IsRegular() {
		return fmt.Errorf("--monitor-app %q is not a regular file", p)
	}
	return nil
}

func (f *sysFlags) newSystem(eps []pathconf.Endpoint, lan lanSpec, inbound bool, _ *slog.Logger) (*upSystem, error) {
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
	cfg := winsession.Config{
		TUN:            *f.tun,
		App:            exe,
		Endpoints:      wfpEndpoints(eps),
		InboundReplies: inbound,
		// The paths carry no IPv6 yet: block it, as on Linux.
		IPv6Tunnel: false,
		StateFile:  *f.state,
		MonitorApp: *f.monitorApp,
	}.WithDefaults()
	// With auto the session detects the adapter subnets itself, at Lock
	// and again while running; an explicit list is never rewritten.
	if lan.auto {
		cfg.AutoLAN, cfg.ExtraLAN = true, lan.extra
	} else {
		cfg.LAN = lan.extra
	}
	s := &winsession.Session{Runner: sysexec.Exec{}, Firewall: wfp.Firewall{}, Interfaces: netcfg.Interfaces, Config: cfg}
	var refreshLAN func(context.Context) error
	if cfg.AutoLAN {
		refreshLAN = s.RefreshLAN
	}
	lockAttrs := []any{"wfp_provider", wfp.ProviderKey.String(), "endpoints", len(cfg.Endpoints),
		"lan", fmt.Sprint(lan.prefixes(cfg.TUN)), "lan_auto", lan.auto, "ipv6", "block"}
	if cfg.MonitorApp != "" {
		lockAttrs = append(lockAttrs, "monitor_app", cfg.MonitorApp)
	}
	return &upSystem{
		refreshLAN: refreshLAN,
		Session:    s,
		tun:        cfg.TUN,
		tunAddr:    cfg.TUNAddr,
		ipv4Only:   !cfg.IPv6Tunnel,
		lockAttrs:  lockAttrs,
		dnsMode:    func() string { return "interface " + cfg.DNSAddr.String() },
		// A bundle update changes the admitted entries in place
		// (Session.AllowEndpoints widens, then narrows); a failure leaves
		// the kill switch on the old or the widened set, never open.
		allowEndpoints: func(ctx context.Context, eps []pathconf.Endpoint) error {
			ctx, cancel := context.WithTimeout(ctx, sysTimeout)
			defer cancel()
			return s.AllowEndpoints(ctx, wfpEndpoints(eps))
		},
		recover:     s.Recover,
		pollGateway: s.CurrentGateway,
	}, nil
}

// wfpEndpoints converts the entry endpoints of a path configuration to the
// kill switch's endpoint type.
func wfpEndpoints(eps []pathconf.Endpoint) []wfp.Endpoint {
	out := make([]wfp.Endpoint, len(eps))
	for i, e := range eps {
		out[i] = wfp.Endpoint{Addr: e.Addr, Port: e.Port, Proto: e.Proto}
	}
	return out
}

func (f *sysFlags) down(ctx context.Context) error {
	return winsession.Down(ctx, sysexec.Exec{}, wfp.Firewall{}, *f.state)
}

func bootKillSwitchRecovery(string) (string, string, bool) { return "", "", false }

func cleanupBootState(string) error { return nil }

func isSystemStopping(context.Context) bool { return false }

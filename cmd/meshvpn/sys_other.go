//go:build !windows && !android

package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"meshvpn.local/client/pathconf"
	"meshvpn.local/client/platform/linux/killswitch"
	"meshvpn.local/client/platform/linux/session"
	"meshvpn.local/client/platform/linux/sysexec"
)

const bootKillSwitchFilename = "killswitch.nft"

func bootKillSwitchPath(stateDir string) string {
	return filepath.Join(stateDir, bootKillSwitchFilename)
}

func writeBootKillSwitch(path, script string) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	cleanup := func() {
		_ = f.Close()
		_ = os.Remove(tmp)
	}
	if err := f.Chmod(0o600); err != nil {
		cleanup()
		return err
	}
	if _, err := f.WriteString(script); err != nil {
		cleanup()
		return err
	}
	if err := f.Sync(); err != nil {
		cleanup()
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

func removeBootKillSwitch(path string) error {
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

func bootKillSwitchRecovery(stateDir string) (path, fallback string, armed bool) {
	p := bootKillSwitchPath(stateDir)
	st, err := os.Stat(p)
	if err != nil || st.IsDir() || st.Size() == 0 {
		return "", "", false
	}
	return p, fmt.Sprintf("sudo nft delete table inet %s && sudo rm -f %s", killswitch.DefaultTable, p), true
}

func cleanupBootState(stateDir string) error {
	return removeBootKillSwitch(bootKillSwitchPath(stateDir))
}

func isSystemStopping(ctx context.Context) bool {
	if runtime.GOOS != "linux" {
		return false
	}
	cctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	out, _ := exec.CommandContext(cctx, "systemctl", "is-system-running").Output()
	return strings.TrimSpace(string(out)) == "stopping"
}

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
	// monitorMark (--monitor-mark, opt-in, 0 = off) is the fwmark of an
	// external measurement service (meshmon, issue #9; it uses 0x4d58).
	// Sockets carrying it bypass the tunnel (policy rule to the main
	// table) and the kill switch (any address, DNS and IPv6 included), so
	// the service can probe the paths directly while `up` runs. Setting
	// SO_MARK needs CAP_NET_ADMIN, so only a privileged process can use
	// the exemption. Must differ from --mark and --geo-mark.
	monitorMark *uint
}

func addSysFlags(fs *flag.FlagSet) *sysFlags {
	return &sysFlags{
		tun:  fs.String("tun", session.DefaultTUN, "TUN interface name"),
		mark: fs.Uint("mark", session.DefaultMark, "fwmark of the engine's outer sockets (also the routing table and rule priority)"),
		geo:  addGeoFlags(fs),
		monitorMark: fs.Uint("monitor-mark", 0, "fwmark of an external measurement service (e.g. 0x4d58) whose sockets bypass the tunnel "+
			"and the kill switch; 0 (default) disables the exemption; must differ from --mark and --geo-mark"),
	}
}

func (f *sysFlags) validate() error {
	if *f.mark == 0 || *f.mark > 0xffffffff {
		return errors.New("--mark must be a non-zero 32-bit value")
	}
	if m := *f.monitorMark; m != 0 {
		if m > 0xffffffff || m == *f.mark || (*f.geo.enabled && m == *f.geo.mark) {
			return errors.New("--monitor-mark must be a 32-bit value different from --mark and --geo-mark")
		}
	}
	return nil
}

func (f *sysFlags) newSystem(eps []pathconf.Endpoint, lan lanSpec, inbound bool, log *slog.Logger) (*upSystem, error) {
	scfg := session.Config{
		TUN:            *f.tun,
		Mark:           uint32(*f.mark), //nolint:gosec // range checked by validate
		Endpoints:      killswitchEndpoints(eps),
		InboundReplies: inbound,
		// The paths carry no IPv6 yet (fixture and v0 configs are IPv4):
		// block it rather than let it pass outside the tunnel.
		IPv6:        killswitch.IPv6Block,
		MonitorMark: uint32(*f.monitorMark), //nolint:gosec // range checked by validate
	}.WithDefaults()
	// With auto the session detects the interface subnets itself, at Lock
	// and again while running; an explicit list is never rewritten.
	if lan.auto {
		scfg.AutoLAN, scfg.ExtraLAN = true, lan.extra
	} else {
		scfg.LAN = lan.extra
	}
	geo, err := setupGeo(f.geo, scfg.Mark, scfg.IPv6 == killswitch.IPv6Tunnel, log)
	if err != nil {
		return nil, err
	}
	if geo != nil {
		scfg.DirectMark, scfg.DirectDNS = geo.mark, geo.dns
	}
	lockAttrs := []any{"table", killswitch.DefaultTable, "endpoints", len(scfg.Endpoints),
		"lan", fmt.Sprint(lan.prefixes(scfg.TUN)), "lan_auto", lan.auto, "ipv6", "block",
		// Said in the log because it cuts existing sessions.
		"inbound", "replies only to the lan subnets over IPv4 (add others with --lan auto,CIDR)"}
	if scfg.MonitorMark != 0 {
		lockAttrs = append(lockAttrs, "monitor_mark", fmt.Sprintf("%#x", scfg.MonitorMark))
	}
	s := &session.Session{Runner: sysexec.Exec{}, Config: scfg}
	var refreshLAN func(context.Context) error
	if scfg.AutoLAN {
		refreshLAN = s.RefreshLAN
	}
	return &upSystem{
		refreshLAN: refreshLAN,
		Session:    s,
		tun:        scfg.TUN,
		tunAddr:    scfg.TUNAddr,
		mark:       scfg.Mark,
		ipv4Only:   scfg.IPv6 == killswitch.IPv6Block,
		lockAttrs:  lockAttrs,
		dnsMode:    func() string { return s.DNSMode.String() },
		geo:        geo,
		allowEndpoints: func(ctx context.Context, eps []pathconf.Endpoint) error {
			ctx, cancel := context.WithTimeout(ctx, sysTimeout)
			defer cancel()
			return killswitch.KillSwitch{Runner: s.Runner}.Update(ctx, scfg.KillSwitch().Table, killswitchEndpoints(eps))
		},
		recover:     s.Recover,
		pollGateway: s.CurrentGateway,
		saveBootKillSwitch: func(stateDir string) error {
			script, err := killswitch.RenderBoot(scfg.KillSwitch())
			if err != nil {
				return err
			}
			return writeBootKillSwitch(bootKillSwitchPath(stateDir), script)
		},
		removeBootKillSwitch: func(stateDir string) error {
			return cleanupBootState(stateDir)
		},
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

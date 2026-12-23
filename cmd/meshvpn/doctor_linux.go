//go:build linux && !android

package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"meshvpn.local/client/platform/linux/routes"
	"meshvpn.local/client/platform/linux/session"
	"meshvpn.local/client/platform/linux/sysexec"
)

const capNetAdminBit = 12

func checkTUNAndPrivileges() doctorCheck {
	return checkLinuxTUNAndPrivileges(os.Geteuid, readProcStatusCapEff, func() (os.FileInfo, error) {
		return os.Stat("/dev/net/tun")
	})
}

func checkLinuxTUNAndPrivileges(
	geteuid func() int,
	readCapEff func() (uint64, error),
	statTUN func() (os.FileInfo, error),
) doctorCheck {
	euid := geteuid()
	privileged := euid == 0
	privDetail := "uid=0"
	if !privileged && readCapEff != nil {
		if eff, err := readCapEff(); err == nil && (eff&(1<<capNetAdminBit)) != 0 {
			privileged = true
			privDetail = "CAP_NET_ADMIN"
		}
	}

	tunOK := false
	tunIssue := ""
	fi, err := statTUN()
	if err != nil {
		tunIssue = "/dev/net/tun not found"
	} else if fi.Mode()&(os.ModeDevice|os.ModeCharDevice) != (os.ModeDevice | os.ModeCharDevice) {
		tunIssue = "/dev/net/tun is not a character device"
	} else {
		tunOK = true
	}

	if privileged && tunOK {
		return doctorCheck{
			Name:   "tun_privileges",
			Status: doctorOK,
			Detail: fmt.Sprintf("privileged (%s), /dev/net/tun present", privDetail),
		}
	}
	var details, hints []string
	if !privileged {
		details = append(details, "missing root or CAP_NET_ADMIN")
		hints = append(hints, "run as root (sudo) or grant CAP_NET_ADMIN with setcap cap_net_admin+ep")
	}
	if !tunOK {
		details = append(details, tunIssue)
		hints = append(hints, "load the tun kernel module (modprobe tun) or enable TUN in this container/VM")
	}
	return doctorCheck{
		Name:   "tun_privileges",
		Status: doctorFail,
		Detail: strings.Join(details, "; "),
		Hint:   strings.Join(hints, "; "),
	}
}

func readProcStatusCapEff() (uint64, error) {
	b, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return 0, err
	}
	return parseCapEff(string(b))
}

func parseCapEff(status string) (uint64, error) {
	for _, line := range strings.Split(status, "\n") {
		if val, ok := strings.CutPrefix(line, "CapEff:"); ok {
			val = strings.TrimSpace(val)
			return strconv.ParseUint(val, 16, 64)
		}
	}
	return 0, fmt.Errorf("CapEff not found in /proc/self/status")
}

func checkPlatformTooling() doctorCheck {
	return checkLinuxTools(exec.LookPath)
}

func checkLinuxTools(lookPath func(string) (string, error)) doctorCheck {
	var missing []string
	for _, tool := range []string{"nft", "ip"} {
		if _, err := lookPath(tool); err != nil {
			missing = append(missing, tool)
		}
	}
	if len(missing) > 0 {
		return doctorCheck{
			Name:   "system_tools",
			Status: doctorFail,
			Detail: "missing required tool(s): " + strings.Join(missing, ", "),
			Hint:   "install nftables and iproute2 (e.g. 'apt install nftables iproute2')",
		}
	}
	return doctorCheck{
		Name:   "system_tools",
		Status: doctorOK,
		Detail: "nft and ip found",
	}
}

func checkVPNConflict(ctx context.Context, killSwitchLikely bool) doctorCheck {
	return checkLinuxVPNConflict(
		ctx,
		os.ReadFile,
		isLinuxTUNOrWireGuard,
		sysexec.Exec{},
		session.DefaultTUN,
		killSwitchLikely,
	)
}

const doctorMaxConflictItems = 3

var (
	reLinuxIfaceName = regexp.MustCompile(`^[a-zA-Z0-9_.-]{1,15}$`)
	vpnIfacePrefixes = []string{
		"tailscale",
		"nordlynx",
		"proton",
		"mullvad",
		"cloudflarewarp",
		"warp",
		"windscribe",
		"surfshark",
		"expressvpn",
		"torguard",
		"nebula",
		"cscotun",
		"clash",
		"mihomo",
		"sing-tun",
		"sing_tun",
		"singtun",
		"singbox",
		"sing-box",
		"xray",
		"v2ray",
		"nekoray",
		"hiddify",
		"vpn",
	}
	vpnIfaceShortPrefixes = []string{"tun", "tap", "utun", "wg", "awg"}
)

type routeConflict struct {
	iface  string
	family string
	split  bool
}

type ruleConflict struct {
	family string
	prio   int
	reason string
}

func checkLinuxVPNConflict(
	ctx context.Context,
	readFile func(string) ([]byte, error),
	isTUNOrWG func(string) bool,
	runner sysexec.Runner,
	ownTUN string,
	killSwitchLikely bool,
) doctorCheck {
	var routeConflicts []routeConflict
	var ruleConflicts []ruleConflict
	var readErrors []string
	sawOwnTUN := false

	seenRoutes := make(map[routeConflict]struct{})
	addRoute := func(rc routeConflict) {
		if _, exists := seenRoutes[rc]; exists {
			return
		}
		seenRoutes[rc] = struct{}{}
		routeConflicts = append(routeConflicts, rc)
	}

	routesReadable := false
	if readFile != nil {
		if data, err := readFile("/proc/net/route"); err == nil {
			routesReadable = true
			for _, rc := range parseProcNetRouteDefaults(data) {
				if rc.iface == "lo" {
					continue
				}
				if ownTUN != "" && rc.iface == ownTUN {
					sawOwnTUN = true
					continue
				}
				if isVPNIface(rc.iface, isTUNOrWG) {
					addRoute(rc)
				}
			}
		} else {
			readErrors = append(readErrors, "IPv4 routes unavailable")
		}

		if data, err := readFile("/proc/net/ipv6_route"); err == nil {
			routesReadable = true
			for _, rc := range parseProcNetIPv6RouteDefaults(data) {
				if rc.iface == "lo" {
					continue
				}
				if ownTUN != "" && rc.iface == ownTUN {
					sawOwnTUN = true
					continue
				}
				if isVPNIface(rc.iface, isTUNOrWG) {
					addRoute(rc)
				}
			}
		} else if !errors.Is(err, os.ErrNotExist) {
			readErrors = append(readErrors, "IPv6 routes unavailable")
		}
	}

	rulesReadable := false
	if runner != nil {
		for _, fam := range []struct {
			flag string
			name string
		}{
			{"-4", "IPv4"},
			{"-6", "IPv6"},
		} {
			out, err := runner.Run(ctx, "", "ip", fam.flag, "rule", "show")
			if err != nil {
				if fam.flag == "-6" && isIPv6UnavailableErr(err) {
					continue
				}
				readErrors = append(readErrors, fam.name+" policy rules unavailable")
				continue
			}
			rulesReadable = true
			ruleConflicts = append(ruleConflicts, parseIPRules(out, fam.name)...)
		}
	}

	if len(routeConflicts) > 0 || len(ruleConflicts) > 0 {
		var parts []string
		if len(routeConflicts) > 0 {
			limit := min(len(routeConflicts), doctorMaxConflictItems)
			for _, rc := range routeConflicts[:limit] {
				kind := "default route"
				if rc.split {
					kind = "split default route"
				}
				parts = append(parts, fmt.Sprintf("another VPN or proxy interface (%s) owns the %s %s", rc.iface, rc.family, kind))
			}
			if extra := len(routeConflicts) - limit; extra > 0 {
				parts = append(parts, fmt.Sprintf("+%d more conflicting route(s)", extra))
			}
		}
		if len(ruleConflicts) > 0 {
			limit := min(len(ruleConflicts), doctorMaxConflictItems)
			var rlist []string
			for _, rc := range ruleConflicts[:limit] {
				rlist = append(rlist, fmt.Sprintf("%s priority %d %s", rc.family, rc.prio, rc.reason))
			}
			msg := "conflicting policy routing rule(s) found (" + strings.Join(rlist, ", ")
			if extra := len(ruleConflicts) - limit; extra > 0 {
				msg += fmt.Sprintf(", +%d more", extra)
			}
			msg += ")"
			parts = append(parts, msg)
		}
		return doctorCheck{
			Name:   "vpn_conflict",
			Status: doctorWarn,
			Detail: strings.Join(parts, "; "),
			Hint:   "disconnect or stop the other VPN or proxy app (for example OpenVPN, WireGuard, Tailscale, Clash, or sing-box) before running 'meshvpn up'; two VPNs or TUN proxies conflict over routing and DNS",
		}
	}

	if len(readErrors) > 0 {
		if !routesReadable && !rulesReadable {
			return doctorCheck{
				Name:   "vpn_conflict",
				Status: doctorSkip,
				Detail: "could not inspect routing table or policy rules (" + strings.Join(readErrors, "; ") + ")",
			}
		}
		return doctorCheck{
			Name:   "vpn_conflict",
			Status: doctorSkip,
			Detail: "no VPN conflicts found in readable tables, but check was incomplete (" + strings.Join(readErrors, "; ") + ")",
		}
	}

	detail := "no conflicting VPN or proxy routes or policy rules found"
	if killSwitchLikely || sawOwnTUN {
		detail += " (meshvpn tunnel ignored)"
	}
	return doctorCheck{
		Name:   "vpn_conflict",
		Status: doctorOK,
		Detail: detail,
	}
}

func isIPv6UnavailableErr(err error) bool {
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "address family not supported") ||
		strings.Contains(msg, "not supported by protocol")
}

func isVPNIface(iface string, isTUNOrWG func(string) bool) bool {
	if isTUNOrWG != nil && isTUNOrWG(iface) {
		return true
	}
	low := strings.ToLower(iface)
	for _, p := range vpnIfaceShortPrefixes {
		if rest, ok := strings.CutPrefix(low, p); ok {
			if rest == "" || rest[0] == '-' || rest[0] == '_' || (rest[0] >= '0' && rest[0] <= '9') {
				return true
			}
		}
	}
	if strings.HasPrefix(low, "zt") && len(low) >= 8 {
		return true
	}
	for _, p := range vpnIfacePrefixes {
		if strings.HasPrefix(low, p) {
			return true
		}
	}
	return false
}

func isLinuxTUNOrWireGuard(iface string) bool {
	if !reLinuxIfaceName.MatchString(iface) || iface == "." || iface == ".." {
		return false
	}
	base := filepath.Join("/sys/class/net", iface)
	if _, err := os.Stat(filepath.Join(base, "tun_flags")); err == nil { //nolint:gosec // G703: validated iface under /sys/class/net
		return true
	}
	uevent, err := os.ReadFile(filepath.Join(base, "uevent")) //nolint:gosec // G304: validated iface under /sys/class/net
	if err != nil {
		return false
	}
	for _, line := range strings.Split(string(uevent), "\n") {
		line = strings.TrimSpace(line)
		if line == "DEVTYPE=wireguard" || line == "DEVTYPE=amneziawg" {
			return true
		}
	}
	return false
}

func parseProcNetRouteDefaults(data []byte) []routeConflict {
	var out []routeConflict
	sc := bufio.NewScanner(bytes.NewReader(data))
	first := true
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		if first {
			first = false
			if strings.HasPrefix(line, "Iface") {
				continue
			}
		}
		fields := strings.Fields(line)
		if len(fields) < 8 {
			continue
		}
		iface := fields[0]
		flags, err := strconv.ParseUint(fields[3], 16, 32)
		if err != nil || flags&0x1 == 0 { // RTF_UP
			continue
		}
		destVal, err1 := strconv.ParseUint(fields[1], 16, 32)
		maskVal, err2 := strconv.ParseUint(fields[7], 16, 32)
		if err1 != nil || err2 != nil {
			continue
		}
		var db, mb [4]byte
		binary.NativeEndian.PutUint32(db[:], uint32(destVal))
		binary.NativeEndian.PutUint32(mb[:], uint32(maskVal))
		dest := netip.AddrFrom4(db)
		mask := netip.AddrFrom4(mb)

		zero := netip.AddrFrom4([4]byte{0, 0, 0, 0})
		half := netip.AddrFrom4([4]byte{128, 0, 0, 0})
		switch {
		case dest == zero && mask == zero:
			out = append(out, routeConflict{iface: iface, family: "IPv4", split: false})
		case (dest == zero || dest == half) && mask == half:
			out = append(out, routeConflict{iface: iface, family: "IPv4", split: true})
		}
	}
	return out
}

func parseProcNetIPv6RouteDefaults(data []byte) []routeConflict {
	var out []routeConflict
	sc := bufio.NewScanner(bytes.NewReader(data))
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) < 10 {
			continue
		}
		dest := strings.ToLower(fields[0])
		prefixLen, err := strconv.ParseUint(fields[1], 16, 8)
		if err != nil {
			continue
		}
		flags, err := strconv.ParseUint(fields[8], 16, 32)
		if err != nil || flags&0x1 == 0 { // RTF_UP
			continue
		}
		iface := fields[9]
		const v6Zero = "00000000000000000000000000000000"
		const v6Half = "80000000000000000000000000000000"
		switch {
		case prefixLen == 0 && dest == v6Zero:
			out = append(out, routeConflict{iface: iface, family: "IPv6", split: false})
		case prefixLen == 1 && (dest == v6Zero || dest == v6Half):
			out = append(out, routeConflict{iface: iface, family: "IPv6", split: true})
		}
	}
	return out
}

func parseIPRules(out, family string) []ruleConflict {
	var conflicts []ruleConflict
	for _, raw := range strings.Split(out, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" {
			continue
		}
		prioStr, rest, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		prio, err := strconv.Atoi(strings.TrimSpace(prioStr))
		if err != nil {
			continue
		}
		toks := strings.Fields(rest)
		if len(toks) == 0 {
			continue
		}

		fromAll := false
		hasSpecificTo := false
		hasNarrowing := false
		hasFwmark := false
		suppressZero := false
		table := ""
		action := ""

		for i := 0; i < len(toks); i++ {
			t := toks[i]
			switch t {
			case "from":
				if i+1 < len(toks) && toks[i+1] == "all" {
					fromAll = true
					i++
				}
			case "to":
				if i+1 < len(toks) {
					if toks[i+1] != "all" {
						hasSpecificTo = true
					}
					i++
				}
			case "fwmark":
				hasFwmark = true
				if i+1 < len(toks) {
					i++
				}
			case "lookup", "table":
				if i+1 < len(toks) {
					table = toks[i+1]
					i++
				}
			case "suppress_prefixlength":
				if i+1 < len(toks) {
					if toks[i+1] == "0" {
						suppressZero = true
					}
					i++
				}
			case "iif", "oif", "uidrange", "sport", "dport", "ipproto", "tos":
				hasNarrowing = true
				if i+1 < len(toks) {
					i++
				}
			case "unreachable", "blackhole", "prohibit":
				action = t
			}
		}

		if isOwnMeshVPNRule(prio, table, suppressZero, hasFwmark) {
			continue
		}
		if table != "" && isBuiltinTable(table) && !suppressZero && action == "" {
			continue
		}
		catchAll := (fromAll && !hasSpecificTo && !hasNarrowing) || suppressZero
		if !catchAll {
			continue
		}

		var reason string
		switch {
		case suppressZero:
			reason = "suppress_prefixlength 0"
		case action != "":
			reason = action
		case table != "" && !isBuiltinTable(table):
			reason = "lookup " + table
		default:
			continue
		}
		conflicts = append(conflicts, ruleConflict{
			family: family,
			prio:   prio,
			reason: reason,
		})
	}
	return conflicts
}

func isBuiltinTable(table string) bool {
	return slices.Contains([]string{"local", "255", "main", "254", "default", "253", "unspec", "0"}, strings.ToLower(table))
}

func isOwnMeshVPNRule(prio int, table string, suppressZero, hasFwmark bool) bool {
	ownTableDec := strconv.Itoa(routes.DefaultTable)
	ownTableHex := fmt.Sprintf("0x%x", routes.DefaultTable)
	if table == ownTableDec || strings.EqualFold(table, ownTableHex) {
		return true
	}
	if prio >= routes.DefaultPriority-3 && prio <= routes.DefaultPriority {
		if strings.EqualFold(table, "main") && (suppressZero || hasFwmark) {
			return true
		}
	}
	return false
}

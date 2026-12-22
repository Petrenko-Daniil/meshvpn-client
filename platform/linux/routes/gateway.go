//go:build linux && !android

package routes

import (
	"bufio"
	"encoding/binary"
	"io"
	"net/netip"
	"os"
	"strconv"
	"strings"

	"meshvpn.local/client/platform"
)

// ParseDefaultGateway parses a Linux /proc/net/route table and returns the
// active physical IPv4 default gateway (lowest metric, ignoring loopback and
// ignoreIface such as the VPN's TUN device).
func ParseDefaultGateway(r io.Reader, ignoreIface string) (platform.Gateway, error) {
	sc := bufio.NewScanner(r)
	first := true
	var best platform.Gateway
	found := false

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
		dest := fields[1]
		gwHex := fields[2]
		flagsHex := fields[3]
		metricStr := fields[6]
		mask := fields[7]

		if iface == "lo" || (ignoreIface != "" && iface == ignoreIface) {
			continue
		}
		if dest != "00000000" || mask != "00000000" {
			continue
		}
		flags, err := strconv.ParseUint(flagsHex, 16, 32)
		if err != nil || flags&0x1 == 0 { // RTF_UP
			continue
		}
		gwVal, err := strconv.ParseUint(gwHex, 16, 32)
		if err != nil {
			continue
		}
		var b [4]byte
		binary.NativeEndian.PutUint32(b[:], uint32(gwVal))
		metric, err := strconv.ParseUint(metricStr, 10, 32)
		if err != nil {
			metric = 0
		}
		if !found || uint32(metric) < best.Metric {
			found = true
			best = platform.Gateway{
				Iface:   iface,
				NextHop: netip.AddrFrom4(b),
				Metric:  uint32(metric),
				Present: true,
			}
		}
	}
	if err := sc.Err(); err != nil {
		return platform.Gateway{}, err
	}
	return best, nil
}

// CurrentDefaultGateway reads /proc/net/route and returns the active physical
// IPv4 default gateway outside ignoreIface.
func CurrentDefaultGateway(ignoreIface string) (platform.Gateway, error) {
	f, err := os.Open("/proc/net/route")
	if err != nil {
		return platform.Gateway{}, err
	}
	defer func() { _ = f.Close() }()
	return ParseDefaultGateway(f, ignoreIface)
}

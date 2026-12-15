package telemetry

import (
	"bufio"
	"io"
	"strconv"
	"strings"
)

// NetState is the observed host default-route state (never carries IP addresses).
type NetState struct {
	Iface           string
	HasDefaultRoute bool
}

// ParseProcNetRoute parses a Linux /proc/net/route table and returns the
// active physical default route (lowest metric, ignoring loopback and
// ignoreIface such as the VPN's own TUN device).
func ParseProcNetRoute(r io.Reader, ignoreIface string) (NetState, error) {
	sc := bufio.NewScanner(r)
	first := true
	found := false
	bestMetric := int64(0)
	bestIface := ""

	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		if first {
			first = false
			// Header line: Iface Destination Gateway Flags RefCnt Use Metric Mask ...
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
		metric, err := strconv.ParseInt(metricStr, 10, 64)
		if err != nil {
			metric = 0
		}
		if !found || metric < bestMetric {
			found = true
			bestMetric = metric
			bestIface = iface
		}
	}
	if err := sc.Err(); err != nil {
		return NetState{}, err
	}
	if !found {
		return NetState{HasDefaultRoute: false}, nil
	}
	return NetState{Iface: bestIface, HasDefaultRoute: true}, nil
}

// NetMonitor polls the host's default route and reports transitions.
type NetMonitor struct {
	pollFn  func() (NetState, error)
	hasLast bool
	last    NetState
}

// NewNetMonitor returns a NetMonitor backed by the platform route source
// (/proc/net/route on Linux; nil on unsupported platforms).
func NewNetMonitor(ignoreIface string) *NetMonitor {
	fn := defaultRoutePoller(ignoreIface)
	if fn == nil {
		return nil
	}
	return &NetMonitor{pollFn: fn}
}

// NewNetMonitorWithFunc creates a NetMonitor with a custom poll function (for tests).
func NewNetMonitorWithFunc(pollFn func() (NetState, error)) *NetMonitor {
	return &NetMonitor{pollFn: pollFn}
}

// Poll checks the current default-route state and reports whether it changed
// since the previous call (always true on the first successful poll).
func (m *NetMonitor) Poll() (state NetState, changed bool, err error) {
	if m == nil || m.pollFn == nil {
		return NetState{}, false, nil
	}
	s, err := m.pollFn()
	if err != nil {
		return NetState{}, false, err
	}
	if !m.hasLast || s != m.last {
		m.hasLast = true
		m.last = s
		return s, true, nil
	}
	return s, false, nil
}

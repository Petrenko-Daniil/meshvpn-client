//go:build linux && !android

package main

import (
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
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

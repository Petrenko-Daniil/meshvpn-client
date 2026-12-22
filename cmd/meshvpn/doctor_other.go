//go:build !linux && !windows && !android

package main

func checkTUNAndPrivileges() doctorCheck {
	return doctorCheck{
		Name:   "tun_privileges",
		Status: doctorSkip,
		Detail: "TUN checks are only implemented for Linux and Windows",
	}
}

func checkPlatformTooling() doctorCheck {
	return doctorCheck{
		Name:   "system_tools",
		Status: doctorSkip,
		Detail: "nft/ip/service checks are not applicable on this OS",
	}
}

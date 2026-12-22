//go:build android

package main

func checkTUNAndPrivileges() doctorCheck {
	return doctorCheck{
		Name:   "tun_privileges",
		Status: doctorSkip,
		Detail: "Android TUN and permissions are managed by VpnService",
	}
}

func checkPlatformTooling() doctorCheck {
	return doctorCheck{
		Name:   "system_tools",
		Status: doctorSkip,
		Detail: "system tools (nft/ip) are not used on Android",
	}
}

//go:build android

package main

import "context"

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

func checkVPNConflict(context.Context, bool) doctorCheck {
	return doctorCheck{
		Name:   "vpn_conflict",
		Status: doctorSkip,
		Detail: "VPN/proxy route conflict check is managed by Android VpnService",
	}
}

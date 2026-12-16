//go:build !(with_wireguard && with_awg && with_gvisor)

package pathconf

const awgSupported = false

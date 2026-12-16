//go:build with_wireguard && with_awg && with_gvisor

package pathconf

// awgSupported reports whether this client is built with the engine tags an
// AWG endpoint hop needs.
const awgSupported = true

package engine

// SetDefaultInterfaceForTest pins route.default_interface on cfg so loopback
// tests stay hermetic when the host has no default route.
func SetDefaultInterfaceForTest(cfg *Config, iface string) {
	cfg.defaultInterface = iface
}

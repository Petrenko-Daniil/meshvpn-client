package engine

import (
	"context"
	"errors"
	"fmt"
	"net/netip"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/option"
	tun "github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common/control"
	"github.com/sagernet/sing/common/logger"
	"github.com/sagernet/sing/common/x/list"
)

// platformAdapter implements adapter.PlatformInterface so sing-box-lx can
// attach to a caller-supplied TUN file descriptor and invoke Config.Protect
// for outbound sockets without touching netlink or routing tables.
type platformAdapter struct {
	tunFD    int
	tunAddrs []netip.Addr
	protect  func(fd int) error
	openTUN  func(options *tun.Options) (tun.Tun, error)
}

var _ adapter.PlatformInterface = (*platformAdapter)(nil)

func newPlatformAdapter(cfg *Config) adapter.PlatformInterface {
	var tunFD int
	var tunAddrs []netip.Addr
	if cfg.TUN != nil && cfg.TUN.FD > 0 {
		tunFD = cfg.TUN.FD
		if cfg.TUN.Address.IsValid() {
			tunAddrs = []netip.Addr{cfg.TUN.Address.Addr()}
		}
	}
	if tunFD == 0 && cfg.Protect == nil {
		return nil
	}
	return &platformAdapter{
		tunFD:    tunFD,
		tunAddrs: tunAddrs,
		protect:  cfg.Protect,
	}
}

func (*platformAdapter) Initialize(adapter.NetworkManager) error { return nil }

func (p *platformAdapter) UsePlatformAutoDetectInterfaceControl() bool {
	return p.protect != nil
}

func (p *platformAdapter) AutoDetectInterfaceControl(fd int) error {
	if p.protect == nil {
		return nil
	}
	return p.protect(fd)
}

func (p *platformAdapter) UsePlatformInterface() bool {
	return p.tunFD > 0
}

func (p *platformAdapter) OpenInterface(options *tun.Options, _ option.TunPlatformOptions) (tun.Tun, error) {
	if p.openTUN != nil {
		return p.openTUN(options)
	}
	dup, err := dupFD(p.tunFD)
	if err != nil {
		return nil, fmt.Errorf("dup tun fd %d: %w", p.tunFD, err)
	}
	options.FileDescriptor = dup
	iface, err := tun.New(*options)
	if err != nil {
		_ = closeFD(dup)
		return nil, fmt.Errorf("open tun fd %d: %w", p.tunFD, err)
	}
	return iface, nil
}

func (*platformAdapter) ProcessPlatformOptions(option.TunPlatformOptions) error { return nil }

func (*platformAdapter) UsePlatformDefaultInterfaceMonitor() bool { return true }

func (*platformAdapter) CreateDefaultInterfaceMonitor(logger.Logger) tun.DefaultInterfaceMonitor {
	return &noopInterfaceMonitor{}
}

func (*platformAdapter) UsePlatformNetworkInterfaces() bool { return false }

func (*platformAdapter) NetworkInterfaces() ([]adapter.NetworkInterface, error) { return nil, nil }

func (*platformAdapter) UnderNetworkExtension() bool              { return false }
func (*platformAdapter) UnderAppStore() bool                      { return false }
func (*platformAdapter) NetworkExtensionIncludeAllNetworks() bool { return false }

func (*platformAdapter) ClearDNSCache()                       {}
func (*platformAdapter) RequestPermissionForWIFIState() error { return nil }
func (*platformAdapter) ReadWIFIState(context.Context) adapter.WIFIState {
	return adapter.WIFIState{}
}

func (*platformAdapter) UsePlatformConnectionOwnerFinder() bool { return false }
func (*platformAdapter) FindConnectionOwner(*adapter.FindConnectionOwnerRequest) (*adapter.ConnectionOwner, error) {
	return nil, errors.New("not supported")
}

func (*platformAdapter) UsePlatformWIFIMonitor() bool { return false }

func (*platformAdapter) UsePlatformNotification() bool                { return false }
func (*platformAdapter) SendNotification(*adapter.Notification) error { return nil }
func (*platformAdapter) CancelNotification(string, int32) error       { return nil }

func (p *platformAdapter) MyInterfaceAddress() []netip.Addr { return p.tunAddrs }

func (*platformAdapter) UsePlatformNeighborResolver() bool                         { return false }
func (*platformAdapter) StartNeighborMonitor(adapter.NeighborUpdateListener) error { return nil }
func (*platformAdapter) CloseNeighborMonitor(adapter.NeighborUpdateListener) error { return nil }

func (*platformAdapter) UsePlatformShell() bool    { return false }
func (*platformAdapter) CheckPlatformShell() error { return errors.New("not supported") }
func (*platformAdapter) OpenShellSession(*adapter.PlatformUser, string, []string, string, int32, int32) (adapter.ShellSession, error) {
	return nil, errors.New("not supported")
}
func (*platformAdapter) LookupUser(string) (*adapter.PlatformUser, error) {
	return nil, errors.New("not supported")
}
func (*platformAdapter) LookupSFTPServer() (string, error) { return "", errors.New("not supported") }
func (*platformAdapter) ReadSystemSSHHostKey() ([]byte, error) {
	return nil, errors.New("not supported")
}
func (*platformAdapter) TailscaleHostname() string { return "" }

func (*platformAdapter) UsePlatformBridge() bool { return false }
func (*platformAdapter) CreateBridge(adapter.BridgeOptions) (adapter.BridgeSession, error) {
	return nil, errors.New("not supported")
}

type noopInterfaceMonitor struct{}

func (*noopInterfaceMonitor) Start() error                         { return nil }
func (*noopInterfaceMonitor) Close() error                         { return nil }
func (*noopInterfaceMonitor) DefaultInterface() *control.Interface { return nil }
func (*noopInterfaceMonitor) OverrideAndroidVPN() bool             { return false }
func (*noopInterfaceMonitor) AndroidVPNEnabled() bool              { return false }
func (*noopInterfaceMonitor) RegisterCallback(tun.DefaultInterfaceUpdateCallback) *list.Element[tun.DefaultInterfaceUpdateCallback] {
	return nil
}
func (*noopInterfaceMonitor) UnregisterCallback(*list.Element[tun.DefaultInterfaceUpdateCallback]) {}
func (*noopInterfaceMonitor) RegisterMyInterface(string)                                           {}
func (*noopInterfaceMonitor) MyInterfaces() []string                                               { return nil }

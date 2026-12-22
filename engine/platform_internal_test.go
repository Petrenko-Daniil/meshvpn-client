package engine

import (
	"context"
	"encoding/json"
	"net/netip"
	"os"
	"runtime"
	"sync"
	"testing"
	"time"

	"github.com/sagernet/sing-box/option"
	tun "github.com/sagernet/sing-tun"
	M "github.com/sagernet/sing/common/metadata"

	"meshvpn.local/core/path"
)

type staticDecider struct{ id path.PathID }

func (d staticDecider) Route(path.ConnMeta) path.Decision {
	return path.Decision{Path: d.id, Reason: path.ReasonPrimary}
}

func TestProtectCallbackUDPListenPacket(t *testing.T) {
	pid := path.PathID("udp1")
	var mu sync.Mutex
	var fds []int

	eng, err := New(Config{
		Listen:  "127.0.0.1:0",
		Decider: staticDecider{id: pid},
		Resolver: func(path.PathSpec) ([]json.RawMessage, error) {
			return []json.RawMessage{json.RawMessage(`{"type":"socks","tag":"s","server":"127.0.0.1","server_port":1080,"version":"5"}`)}, nil
		},
		Protect: func(fd int) error {
			mu.Lock()
			fds = append(fds, fd)
			mu.Unlock()
			return nil
		},
		DialTimeout:    2 * time.Second,
		SampleInterval: 50 * time.Millisecond,
		LogLevel:       "error",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := eng.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = eng.Shutdown() })
	if err := eng.EnsurePaths(context.Background(), []path.PathSpec{{ID: pid, Hops: []path.Hop{{Node: "n", Transport: "socks"}}}}); err != nil {
		t.Fatal(err)
	}

	pc, err := eng.mesh.getPath(pid).root.ListenPacket(context.Background(), M.ParseSocksaddr("127.0.0.1:5353"))
	if err != nil {
		t.Fatalf("ListenPacket: %v", err)
	}
	_ = pc.Close()

	mu.Lock()
	n := len(fds)
	mu.Unlock()
	if n == 0 {
		t.Fatal("Protect was not called for outbound UDP ListenPacket socket")
	}
}

func TestPlatformAdapterOpenInterfaceDupOwnership(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix fd duplication test")
	}
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = r.Close()
		_ = w.Close()
	}()

	cfg := Config{
		TUN: &TUNConfig{
			FD:        int(r.Fd()),
			Stack:     "gvisor",
			Address:   netip.MustParsePrefix("198.18.0.1/29"),
			DNSServer: "1.1.1.1",
		},
	}
	pa := newPlatformAdapter(&cfg).(*platformAdapter)
	if pa == nil || !pa.UsePlatformInterface() {
		t.Fatal("expected platformAdapter with UsePlatformInterface() == true")
	}
	// A pipe is not a TUN device, so tun.New fails after dupFD; the adapter
	// must close its duped fd while leaving the caller's pipe fd usable.
	if _, err := pa.OpenInterface(&tun.Options{}, option.TunPlatformOptions{}); err == nil {
		t.Fatal("expected tun.New to reject a non-TUN pipe fd")
	}
	if _, err := r.Stat(); err != nil {
		t.Fatalf("caller fd was closed or invalidated: %v", err)
	}
}

package engine_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"sync"
	"testing"
	"time"

	"meshvpn.local/client/engine"
	"meshvpn.local/core/path"
)

func TestProtectCallbackTCPAndFailClosed(t *testing.T) {
	hop := newSocksHop(t)
	echo := echoServer(t)
	dec := &switchDecider{}
	pid := path.PathID("p1")
	dec.set(path.Decision{Path: pid, Reason: path.ReasonPrimary})

	var mu sync.Mutex
	var protected []int
	var failProtect bool
	protectErr := errors.New("protect denied")

	eng, err := engine.New(engine.Config{
		Listen:  fmt.Sprintf("127.0.0.1:%d", freeTCPPort(t)),
		Decider: dec,
		Resolver: func(path.PathSpec) ([]json.RawMessage, error) {
			return []json.RawMessage{json.RawMessage(fmt.Sprintf(
				`{"type":"socks","tag":"x","server":"127.0.0.1","server_port":%d,"version":"5"}`, hop.port()))}, nil
		},
		Protect: func(fd int) error {
			mu.Lock()
			defer mu.Unlock()
			protected = append(protected, fd)
			if failProtect {
				return protectErr
			}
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
	if err := eng.EnsurePaths(context.Background(), specs(pid)); err != nil {
		t.Fatal(err)
	}

	// TCP dial through the mesh outbound must invoke Protect.
	c, err := socks5Dial(eng.ProxyAddr(), echo)
	if err != nil {
		t.Fatalf("socks5Dial: %v", err)
	}
	_ = c.Close()

	mu.Lock()
	tcpCount := len(protected)
	mu.Unlock()
	if tcpCount == 0 {
		t.Fatal("Protect was not called for outbound TCP dial")
	}

	// Fail-closed: if Protect returns an error, outbound dials must fail.
	mu.Lock()
	failProtect = true
	before := len(protected)
	mu.Unlock()
	if c, err := socks5Dial(eng.ProxyAddr(), echo); err == nil {
		_ = c.Close()
		t.Fatal("expected dial failure when Protect returns an error")
	}
	mu.Lock()
	after := len(protected)
	mu.Unlock()
	if after <= before {
		t.Fatal("Protect was not invoked on the rejected dial")
	}
}

func TestProtectRejectsOverriddenDialOptions(t *testing.T) {
	resolver := func(path.PathSpec) ([]json.RawMessage, error) {
		return []json.RawMessage{json.RawMessage(`{"type":"direct","tag":"d","bind_interface":"lo"}`)}, nil
	}
	eng, err := engine.New(engine.Config{
		Listen:   fmt.Sprintf("127.0.0.1:%d", freeTCPPort(t)),
		Decider:  &switchDecider{},
		Resolver: resolver,
		Protect:  func(int) error { return nil },
		LogLevel: "error",
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = eng.Shutdown() })
	if err := eng.EnsurePaths(context.Background(), specs("p1")); err == nil {
		t.Fatal("expected EnsurePaths to reject bind_interface when Protect is set")
	}
}

func TestTUNExternalFDValidation(t *testing.T) {
	resolver := func(path.PathSpec) ([]json.RawMessage, error) { return nil, nil }
	addr := netip.MustParsePrefix("198.18.0.1/29")

	good := engine.TUNConfig{
		FD:        42,
		Stack:     "gvisor",
		Address:   addr,
		DNSServer: "1.1.1.1",
		IPv4Only:  true,
	}
	eng, err := engine.New(engine.Config{
		Decider:  &switchDecider{},
		Resolver: resolver,
		TUN:      &good,
		Protect:  func(int) error { return nil },
		LogLevel: "error",
	})
	if err != nil {
		t.Fatalf("valid external TUN config rejected: %v", err)
	}
	if err := eng.Shutdown(); err != nil {
		t.Fatal(err)
	}

	for i, bad := range []engine.TUNConfig{
		{FD: -1, Address: addr, DNSServer: "1.1.1.1"},
		{FD: 42, Name: "name-longer-than-15", Address: addr, DNSServer: "1.1.1.1"},
		{FD: 42, Stack: "unknown", Address: addr, DNSServer: "1.1.1.1"},
	} {
		if _, err := engine.New(engine.Config{Decider: &switchDecider{}, Resolver: resolver, TUN: &bad}); err == nil {
			t.Errorf("case %d: expected validation error", i)
		}
	}
}

package engine

import (
	"context"
	"encoding/json"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"meshvpn.local/core/path"
)

func TestStartRetriesAutoPickedListenPortOnAddrInUse(t *testing.T) {
	t.Run("mixed_auto_port", func(t *testing.T) {
		eng, err := New(Config{
			Listen:  "127.0.0.1:0",
			Decider: noopDecider{},
			Resolver: func(path.PathSpec) ([]json.RawMessage, error) {
				return []json.RawMessage{json.RawMessage(`{"type":"socks","tag":"x","server":"127.0.0.1","server_port":1,"version":"5"}`)}, nil
			},
			LogLevel: "error",
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = eng.Shutdown() })

		// Deterministic simulation of another process stealing the port
		// between resolveListen in New and box.Start in Start.
		stolen := eng.ProxyAddr()
		squat, err := net.Listen("tcp", stolen)
		if err != nil {
			t.Fatalf("steal %s: %v", stolen, err)
		}
		defer func() { _ = squat.Close() }()

		// Pre-registered paths must survive the rebuild on retry.
		if err := eng.EnsurePaths(context.Background(), []path.PathSpec{
			{ID: "pre", Hops: []path.Hop{{Node: "n1", Transport: "direct"}}},
		}); err != nil {
			t.Fatalf("EnsurePaths: %v", err)
		}

		if err := eng.Start(); err != nil {
			t.Fatalf("Start failed on auto-picked port collision: %v", err)
		}
		if got := eng.ProxyAddr(); got == "" || got == stolen {
			t.Fatalf("ProxyAddr = %q, want a different port than stolen %q", got, stolen)
		}
		if !eng.mesh.hasPath("pre") {
			t.Fatal("path registered before Start was lost after retry rebuild")
		}
	})

	t.Run("control_auto_port", func(t *testing.T) {
		eng, err := New(Config{
			Listen:   "127.0.0.1:0",
			Control:  &ControlConfig{Listen: "127.0.0.1:0", Username: "u", Password: "p"},
			Decider:  noopDecider{},
			Resolver: func(path.PathSpec) ([]json.RawMessage, error) { return nil, nil },
			LogLevel: "error",
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = eng.Shutdown() })

		stolen := eng.ControlAddr()
		squat, err := net.Listen("tcp", stolen)
		if err != nil {
			t.Fatalf("steal %s: %v", stolen, err)
		}
		defer func() { _ = squat.Close() }()

		if err := eng.Start(); err != nil {
			t.Fatalf("Start failed on auto-picked control port collision: %v", err)
		}
		if got := eng.ControlAddr(); got == "" || got == stolen {
			t.Fatalf("ControlAddr = %q, want a different port than stolen %q", got, stolen)
		}
	})

	t.Run("mixed_explicit_port_fails", func(t *testing.T) {
		squat, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = squat.Close() }()

		eng, err := New(Config{
			Listen:   squat.Addr().String(),
			Decider:  noopDecider{},
			Resolver: func(path.PathSpec) ([]json.RawMessage, error) { return nil, nil },
			LogLevel: "error",
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = eng.Shutdown() })

		err = eng.Start()
		if err == nil {
			t.Fatalf("Start succeeded on occupied explicit port %s, want address already in use", squat.Addr())
		}
		if !strings.Contains(err.Error(), "address already in use") {
			t.Fatalf("Start error = %q, want address already in use", err)
		}
	})

	t.Run("control_explicit_port_fails", func(t *testing.T) {
		squat, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = squat.Close() }()

		eng, err := New(Config{
			Listen:   "127.0.0.1:0",
			Control:  &ControlConfig{Listen: squat.Addr().String(), Username: "u", Password: "p"},
			Decider:  noopDecider{},
			Resolver: func(path.PathSpec) ([]json.RawMessage, error) { return nil, nil },
			LogLevel: "error",
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = eng.Shutdown() })

		err = eng.Start()
		if err == nil {
			t.Fatalf("Start succeeded on occupied explicit control port %s, want address already in use", squat.Addr())
		}
		if !strings.Contains(err.Error(), "address already in use") {
			t.Fatalf("Start error = %q, want address already in use", err)
		}
	})
}

// TestStartRetryConcurrentShutdownDoesNotLeakBox reproduces the leak where
// Shutdown closes the original box while Start is rebuilding a replacement box
// on an auto-picked listen port collision, and Start then starts and leaks the
// new box after returning "engine: closed".
func TestStartRetryConcurrentShutdownDoesNotLeakBox(t *testing.T) {
	inRetry := make(chan struct{})
	releaseRetry := make(chan struct{})
	var calls atomic.Int32

	eng, err := New(Config{
		Listen:  "127.0.0.1:0",
		Decider: noopDecider{},
		Resolver: func(path.PathSpec) ([]json.RawMessage, error) {
			if calls.Add(1) == 2 {
				close(inRetry)
				<-releaseRetry
			}
			return []json.RawMessage{json.RawMessage(`{"type":"socks","tag":"x","server":"127.0.0.1","server_port":1,"version":"5"}`)}, nil
		},
		LogLevel: "error",
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = eng.Shutdown() })

	stolen := eng.ProxyAddr()
	squat, err := net.Listen("tcp", stolen)
	if err != nil {
		t.Fatalf("steal %s: %v", stolen, err)
	}
	defer func() { _ = squat.Close() }()

	if err := eng.EnsurePaths(context.Background(), []path.PathSpec{
		{ID: "pre", Hops: []path.Hop{{Node: "n1", Transport: "direct"}}},
	}); err != nil {
		t.Fatalf("EnsurePaths: %v", err)
	}

	startErr := make(chan error, 1)
	go func() {
		startErr <- eng.Start()
	}()
	select {
	case <-inRetry:
	case <-time.After(2 * time.Second):
		t.Fatal("Start did not enter retry path")
	}

	if err := eng.Shutdown(); err != nil {
		t.Fatalf("Shutdown: %v", err)
	}
	close(releaseRetry)

	if err := <-startErr; err == nil {
		t.Fatal("Start succeeded after Shutdown, want error")
	}
	if got := eng.ProxyAddr(); got != "" && got != stolen {
		if c, dialErr := net.DialTimeout("tcp", got, 200*time.Millisecond); dialErr == nil {
			_ = c.Close()
			t.Fatalf("rebuilt box leaked live listener at %s after Shutdown and Start returned", got)
		}
	}
}

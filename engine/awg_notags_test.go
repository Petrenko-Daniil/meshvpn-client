//go:build !with_wireguard

package engine_test

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"meshvpn.local/client/engine"
	"meshvpn.local/core/path"
)

// Without the WireGuard endpoint compiled in, a wireguard hop fails with
// sing-box's error naming the missing build tag.
func TestEngineWireGuardHopNeedsBuildTags(t *testing.T) {
	hop := json.RawMessage(`{"type":"wireguard","address":["10.99.0.2/32"],"private_key":"x","peers":[{"address":"192.0.2.10","port":51820,"public_key":"y","allowed_ips":["0.0.0.0/0"]}]}`)
	eng, err := engine.New(engine.Config{
		Decider:  &switchDecider{d: path.Decision{Path: "p1"}},
		Resolver: func(path.PathSpec) ([]json.RawMessage, error) { return []json.RawMessage{hop}, nil },
		LogLevel: "error",
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = eng.Shutdown() })
	err = eng.EnsurePaths(context.Background(), []path.PathSpec{{ID: "p1", Hops: []path.Hop{{Node: "n1", Transport: "awg"}}}})
	if err == nil || !strings.Contains(err.Error(), "with_wireguard") {
		t.Fatalf("EnsurePaths = %v, want build-tag error", err)
	}
}

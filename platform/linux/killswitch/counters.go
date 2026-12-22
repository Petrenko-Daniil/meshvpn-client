//go:build linux && !android

package killswitch

import (
	"context"
	"encoding/json"
	"fmt"
)

// Counters reads the named counters of the table (packets per counter).
func (k KillSwitch) Counters(ctx context.Context, table string) (map[string]uint64, error) {
	if table == "" {
		table = DefaultTable
	}
	if !tableRe.MatchString(table) {
		return nil, fmt.Errorf("killswitch: invalid table name %q", table)
	}
	out, err := k.Runner.Run(ctx, "", k.nft(), "-j", "list", "counters", "table", "inet", table)
	if err != nil {
		return nil, fmt.Errorf("killswitch: counters: %w", err)
	}
	return ParseCounters(out)
}

// ParseCounters parses `nft -j list counters` output.
func ParseCounters(js string) (map[string]uint64, error) {
	var doc struct {
		Nftables []struct {
			Counter *struct {
				Name    string `json:"name"`
				Packets uint64 `json:"packets"`
			} `json:"counter"`
		} `json:"nftables"`
	}
	if err := json.Unmarshal([]byte(js), &doc); err != nil {
		return nil, fmt.Errorf("killswitch: parse counters: %w", err)
	}
	m := map[string]uint64{}
	for _, it := range doc.Nftables {
		if it.Counter != nil {
			m[it.Counter.Name] = it.Counter.Packets
		}
	}
	return m, nil
}

package main

import (
	"flag"
	"fmt"
	"os"

	"meshvpn.local/client/rules"
)

// addRulesFlag registers the optional local override rules file flag shared by
// `meshvpn up` and `meshvpn run`.
func addRulesFlag(fs *flag.FlagSet) *string {
	return fs.String("rules", "", "local override rules file (JSON, direct/tunnel by domain suffix and CIDR)")
}

// loadRulesFile reads and validates the optional local override rules file.
// An empty path returns (nil, nil), leaving default routing unchanged.
func loadRulesFile(path string) (*rules.RuleSet, error) {
	if path == "" {
		return nil, nil
	}
	f, err := os.Open(path) //nolint:gosec // operator-supplied file
	if err != nil {
		return nil, fmt.Errorf("--rules %s: %w", path, err)
	}
	defer func() { _ = f.Close() }()
	rs, err := rules.ParseReader(f)
	if err != nil {
		return nil, fmt.Errorf("--rules %s: %w", path, err)
	}
	return rs, nil
}

package main

import (
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"

	"meshvpn.local/client/engine"
	"meshvpn.local/client/engine/geosplit"
	"meshvpn.local/client/platform/linux/session"
)

// DefaultGeoDir holds the operator's list overrides (docs/CLIENT.md §11.6).
const DefaultGeoDir = "/etc/meshvpn/geo"

// geoFlags are the geo-split flags of `meshvpn up`.
type geoFlags struct {
	enabled *bool
	dir     *string
	dns     *string
	mark    *uint
}

func addGeoFlags(fs *flag.FlagSet) geoFlags { return addGeoFlagsDefault(fs, true) }

// addGeoFlagsDefault registers the geo-split flags with the given default
// of --geo-split (Windows: false, geo-split is not implemented there yet).
func addGeoFlagsDefault(fs *flag.FlagSet, enabled bool) geoFlags {
	return geoFlags{
		enabled: fs.Bool("geo-split", enabled, "send Russian destinations (IP list + domain list) DIRECT, outside the tunnel; false tunnels everything"),
		dir:     fs.String("geo-dir", DefaultGeoDir, "directory with list overrides "+geosplit.CIDRFile+" and "+geosplit.DomainFile+" (missing files: built-in lists); SIGHUP reloads them"),
		dns:     fs.String("geo-dns", "77.88.8.8", "domestic resolver (IPv4, port 53) for names in the domain list, reached directly"),
		mark:    fs.Uint("geo-mark", session.DefaultDirectMark, "fwmark of the engine's direct sockets; must differ from --mark"),
	}
}

// geoSplit is a running geo-split: where its rule sets live and how to
// reload them.
type geoSplit struct {
	dir     string // override directory
	runDir  string // rendered rule sets the engine watches
	ipv6    bool
	mark    uint32
	dns     netip.Addr
	ipPath  string
	domPath string
}

// setupGeo validates the flags, loads the lists and renders the rule sets.
// It returns nil when geo-split is disabled.
func setupGeo(g geoFlags, outerMark uint32, ipv6 bool, log *slog.Logger) (*geoSplit, error) {
	if !*g.enabled {
		return nil, nil
	}
	if *g.mark == 0 || *g.mark > 0xffffffff || uint32(*g.mark) == outerMark { //nolint:gosec // range checked
		return nil, errors.New("--geo-mark must be a non-zero 32-bit value different from --mark")
	}
	dns, err := netip.ParseAddr(*g.dns)
	if err != nil || !dns.Is4() || dns.IsUnspecified() || dns.IsLoopback() {
		return nil, fmt.Errorf("--geo-dns %q must be a unicast IPv4 address", *g.dns)
	}
	s := &geoSplit{dir: *g.dir, runDir: geoRuntimeDir(), ipv6: ipv6, mark: uint32(*g.mark), dns: dns} //nolint:gosec // range checked
	if err := s.reload(log); err != nil {
		return nil, err
	}
	return s, nil
}

// geoRuntimeDir is where the rendered rule sets go: the unit's
// RuntimeDirectory, or /run/meshvpn outside systemd.
func geoRuntimeDir() string {
	base := os.Getenv("RUNTIME_DIRECTORY")
	if base == "" {
		base = "/run/meshvpn"
	}
	return filepath.Join(filepath.SplitList(base)[0], "geo")
}

// reload re-reads the lists and atomically replaces the rule-set files;
// the engine's watcher picks them up. A broken list keeps the old files.
func (s *geoSplit) reload(log *slog.Logger) error {
	lists, err := geosplit.Load(s.dir)
	if err != nil {
		return err
	}
	ipPath, domPath, err := geosplit.WriteRuleSets(s.runDir, lists, s.ipv6)
	if err != nil {
		return err
	}
	s.ipPath, s.domPath = ipPath, domPath
	log.Info("geo-split lists", "cidrs", len(lists.CIDRs), "cidr_source", lists.CIDRSource,
		"domains", len(lists.Domains), "domain_source", lists.DomainSource)
	return nil
}

func (s *geoSplit) engine() *engine.GeoSplitConfig {
	if s == nil {
		return nil
	}
	return &engine.GeoSplitConfig{IPRuleSet: s.ipPath, DomainRuleSet: s.domPath, DirectMark: s.mark, DomesticDNS: s.dns}
}

// session fills the geo-split fields of the session config.
func (s *geoSplit) session(c *session.Config) {
	if s == nil {
		return
	}
	c.DirectMark, c.DirectDNS = s.mark, s.dns
}

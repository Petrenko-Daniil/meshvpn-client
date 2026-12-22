package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/netip"
	"os"
	"strings"

	"meshvpn.local/client/engine"
	"meshvpn.local/client/rules"
)

// addRulesFlag registers the optional local override rules file flag shared by
// `meshvpn up`, `meshvpn run`, and `meshvpn doctor`.
func addRulesFlag(fs *flag.FlagSet) *string {
	return fs.String("rules", "", "local override rules file (JSON, direct/tunnel by domain suffix and CIDR)")
}

// readRulesFile reads and validates a local override rules file.
func readRulesFile(path string) (*rules.RuleSet, error) {
	f, err := os.Open(path) //nolint:gosec // operator-supplied file
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	return rules.ParseReader(f)
}

// loadRulesFile reads and validates the optional local override rules file.
// An empty path returns (nil, nil), leaving default routing unchanged.
func loadRulesFile(path string) (*rules.RuleSet, error) {
	if path == "" {
		return nil, nil
	}
	rs, err := readRulesFile(path)
	if err != nil {
		return nil, fmt.Errorf("--rules %s: %w", path, err)
	}
	return rs, nil
}

type rulesSummary struct {
	Version int
	Rules   int
	Direct  int
	Tunnel  int
	Domains int
	CIDRs   int
}

func summarizeRules(rs *rules.RuleSet) rulesSummary {
	if rs == nil {
		return rulesSummary{}
	}
	s := rulesSummary{
		Version: rs.Version(),
		Rules:   rs.Len(),
	}
	for _, r := range rs.Rules() {
		switch r.Action {
		case rules.ActionDirect:
			s.Direct++
		case rules.ActionTunnel:
			s.Tunnel++
		}
		s.Domains += len(r.DomainSuffix)
		s.CIDRs += len(r.IPCIDR)
	}
	return s
}

type rulesCheckQuery struct {
	Domain string `json:"domain,omitempty"`
	IP     string `json:"ip,omitempty"`
}

type rulesCheckMatch struct {
	RuleIndex int    `json:"rule_index"`
	RuleID    string `json:"rule_id,omitempty"`
	Source    string `json:"source"`
	Action    string `json:"action"`
	MatchKind string `json:"match_kind"`
	Matched   string `json:"matched"`
}

type rulesCheckReport struct {
	Valid   bool             `json:"valid"`
	File    string           `json:"file"`
	Version int              `json:"version"`
	Rules   int              `json:"rules"`
	Direct  int              `json:"direct"`
	Tunnel  int              `json:"tunnel"`
	Domains int              `json:"domains"`
	CIDRs   int              `json:"cidrs"`
	Query   *rulesCheckQuery `json:"query,omitempty"`
	Matched *bool            `json:"matched,omitempty"`
	Match   *rulesCheckMatch `json:"match,omitempty"`
}

// cmdRules dispatches `meshvpn rules` subcommands.
func cmdRules(args []string, stdout, stderr io.Writer) error {
	var sub string
	var rest []string
	if len(args) > 0 {
		sub, rest = args[0], args[1:]
	}
	if sub != "check" {
		return errors.New("usage: meshvpn rules check FILE [--domain X | --ip Y] [--json]")
	}
	return cmdRulesCheck(rest, stdout, stderr)
}

// cmdRulesCheck validates a local override rules file and optionally evaluates
// a domain and/or IP against it without starting the client or touching the OS.
func cmdRulesCheck(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("rules check", flag.ContinueOnError)
	fs.SetOutput(stderr)
	domainFlag := fs.String("domain", "", "domain name to match against the rules")
	ipFlag := fs.String("ip", "", "IP address to match against the rules")
	asJSON := fs.Bool("json", false, "output structured JSON")
	pos, err := parseInterleaved(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return errors.New("need exactly one rules file")
	}

	var (
		hasDomain bool
		hasIP     bool
	)
	fs.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "domain":
			hasDomain = true
		case "ip":
			hasIP = true
		}
	})

	var target rules.Target
	var query *rulesCheckQuery
	if hasDomain || hasIP {
		query = &rulesCheckQuery{}
	}
	if hasDomain {
		d, err := rules.NormalizeQueryDomain(*domainFlag)
		if err != nil {
			return fmt.Errorf("--domain: %w", err)
		}
		target.Domain = d
		query.Domain = d
	}
	if hasIP {
		rawIP := strings.TrimSpace(*ipFlag)
		addr, err := netip.ParseAddr(rawIP)
		if err != nil {
			return fmt.Errorf("--ip: invalid IP address %q: %w", rawIP, err)
		}
		if addr.Zone() != "" {
			return fmt.Errorf("--ip: address %q must not include zone", rawIP)
		}
		addr = addr.Unmap()
		target.Addr = addr
		query.IP = addr.String()
	}

	rs, err := readRulesFile(pos[0])
	if err != nil {
		return fmt.Errorf("%s: %w", pos[0], err)
	}
	sum := summarizeRules(rs)
	rep := rulesCheckReport{
		Valid:   true,
		File:    pos[0],
		Version: sum.Version,
		Rules:   sum.Rules,
		Direct:  sum.Direct,
		Tunnel:  sum.Tunnel,
		Domains: sum.Domains,
		CIDRs:   sum.CIDRs,
		Query:   query,
	}
	if query != nil {
		dec, ok := rs.Match(target)
		rep.Matched = &ok
		if ok {
			rep.Match = &rulesCheckMatch{
				RuleIndex: dec.RuleIndex,
				RuleID:    dec.RuleID,
				Source:    dec.Source,
				Action:    string(dec.Action),
				MatchKind: string(dec.MatchKind),
				Matched:   dec.Matched,
			}
		}
	}

	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(rep)
	}
	formatRulesCheck(stdout, rep)
	return nil
}

func formatRulesCheck(w io.Writer, rep rulesCheckReport) {
	_, _ = fmt.Fprintf(w, "ok: %s (version=%d, rules=%d, direct=%d, tunnel=%d, domains=%d, cidrs=%d)\n",
		rep.File, rep.Version, rep.Rules, rep.Direct, rep.Tunnel, rep.Domains, rep.CIDRs)
	if rep.Query == nil {
		return
	}
	if rep.Match == nil {
		_, _ = fmt.Fprintln(w, "no match: falls through to default routing")
		return
	}
	idPart := ""
	if rep.Match.RuleID != "" {
		idPart = " id=" + rep.Match.RuleID
	}
	_, _ = fmt.Fprintf(w, "match: rule[%d]%s action=%s kind=%s matched=%s source=%s\n",
		rep.Match.RuleIndex, idPart, rep.Match.Action, rep.Match.MatchKind, rep.Match.Matched, rep.Match.Source)
}

// defaultUpTUNConfig returns the engine TUNConfig that `meshvpn up` builds
// with default flags on goos, or nil where `up` is unsupported.
func defaultUpTUNConfig(goos string) *engine.TUNConfig {
	switch goos {
	case "linux":
		return &engine.TUNConfig{
			Name:      "mvtun0",
			Address:   netip.MustParsePrefix("198.18.0.1/29"),
			DNSServer: "1.1.1.1",
			IPv4Only:  true,
			GeoSplit: &engine.GeoSplitConfig{
				DirectMark:  defaultDirectMark,
				DomesticDNS: netip.MustParseAddr("77.88.8.8"),
			},
		}
	case "windows":
		return &engine.TUNConfig{
			IPv4Only: true,
		}
	default:
		return nil
	}
}

// evaluateLocalRules validates a user-supplied rules file for `meshvpn doctor`
// against the default `meshvpn up` TUN config for goos without printing rule
// IDs, domains, CIDRs, or file paths.
func evaluateLocalRules(path, goos string) doctorCheck {
	return evaluateLocalRulesForTUN(path, defaultUpTUNConfig(goos), goos)
}

func evaluateLocalRulesForTUN(path string, tunCfg *engine.TUNConfig, goos string) doctorCheck {
	rs, err := readRulesFile(path)
	if err != nil {
		msg := err.Error()
		var pe *os.PathError
		if errors.As(err, &pe) && pe.Err != nil {
			msg = pe.Err.Error()
		}
		return doctorCheck{
			Name:   "local_rules",
			Status: doctorFail,
			Detail: "local rules file is invalid: " + msg,
			Hint:   "run 'meshvpn rules check <file>' to inspect and fix the rules file",
		}
	}
	sum := summarizeRules(rs)
	detail := fmt.Sprintf("valid (version=%d, rules=%d, direct=%d, tunnel=%d, domains=%d, cidrs=%d)",
		sum.Version, sum.Rules, sum.Direct, sum.Tunnel, sum.Domains, sum.CIDRs)
	if err := engine.ValidateLocalRules(tunCfg, rs); err != nil {
		// Map engine validation errors without forwarding rule IDs or CIDRs.
		msg := err.Error()
		switch {
		case strings.Contains(msg, "geo-split direct mark"):
			reason := "; direct rules require geo-split direct marking (unavailable under 'up')"
			if goos == "windows" {
				reason = "; direct rules require geo-split direct marking (not yet supported on Windows 'up')"
			}
			return doctorCheck{
				Name:   "local_rules",
				Status: doctorWarn,
				Detail: detail + reason,
				Hint:   "use 'meshvpn run --rules <file>' for proxy mode, or remove direct rules for 'meshvpn up'",
			}
		case strings.Contains(msg, "IPv6"):
			return doctorCheck{
				Name:   "local_rules",
				Status: doctorWarn,
				Detail: detail + "; direct IPv6 CIDR(s) will be rejected by 'meshvpn up' while IPv6 is blocked",
				Hint:   "remove IPv6 CIDRs from direct rules for 'meshvpn up', or use 'meshvpn run --rules <file>'",
			}
		default:
			return doctorCheck{
				Name:   "local_rules",
				Status: doctorWarn,
				Detail: detail + "; rejected by engine rule validation for 'meshvpn up'",
				Hint:   "run 'meshvpn rules check <file>' to inspect and fix the rules file",
			}
		}
	}
	return doctorCheck{
		Name:   "local_rules",
		Status: doctorOK,
		Detail: detail,
	}
}

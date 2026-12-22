// Package rules parses, validates, and matches local routing override rules
// for the first step of docs/adr/0040-central-routing-rules.md (proposed).
//
// Scope is intentionally minimal and pure: no filesystem, network, clock, or
// engine integration. Only actions "direct" and "tunnel" with domain-suffix
// and CIDR matchers are supported.
//
// Document format (JSON, UTF-8, strict exact keys, no duplicate keys, no
// unknown fields, no trailing tokens):
//
//	{
//	  "version": 1,
//	  "rules": [
//	    {
//	      "id": "work-direct",
//	      "domain_suffix": ["internal.example.com"],
//	      "ip_cidr": ["192.0.2.0/24", "2001:db8::/32"],
//	      "action": "direct"
//	    },
//	    {
//	      "id": "fallback-tunnel",
//	      "ip_cidr": ["0.0.0.0/0"],
//	      "action": "tunnel"
//	    }
//	  ]
//	}
//
// Rules are evaluated strictly in document order; the first matching rule
// wins. Within a rule, domain_suffix is checked before ip_cidr. To prevent a
// direct rule from accidentally bypassing the tunnel for most or all traffic,
// "direct" rules reject IPv4 prefixes broader than /8, IPv6 prefixes broader
// than /16, single-label domain suffixes, and combined direct IPv4 sets that
// cover more than half of the IPv4 address space; "tunnel" rules allow /0 and
// single-label suffixes.
package rules

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"slices"
	"strings"
	"unicode/utf8"

	"golang.org/x/net/idna"
)

const (
	// FormatVersion is the only supported local override rules file version.
	FormatVersion = 1

	// SourceLocalOverride identifies decisions produced by a local override file.
	SourceLocalOverride = "local_override"

	// MaxFileBytes bounds the raw encoded rules document (1 MiB).
	MaxFileBytes = 1 << 20
	// MaxRules bounds the number of rules allowed in one document.
	MaxRules = 1024
	// MaxRuleIDBytes bounds an optional rule identifier.
	MaxRuleIDBytes = 64
	// MaxDomainLen bounds a normalized ASCII domain suffix (RFC 1035).
	MaxDomainLen = 253
	// MaxDomainsPerRule bounds domain_suffix entries on a single rule.
	MaxDomainsPerRule = 4096
	// MaxCIDRsPerRule bounds ip_cidr entries on a single rule.
	MaxCIDRsPerRule = 4096
	// MaxTotalMatchers bounds total raw domain_suffix and ip_cidr entries
	// across all rules before deduplication.
	MaxTotalMatchers = 65536
	// MinDirectIPv4Bits is the broadest IPv4 prefix length allowed on a direct rule.
	MinDirectIPv4Bits = 8
	// MinDirectIPv6Bits is the broadest IPv6 prefix length allowed on a direct rule.
	MinDirectIPv6Bits = 16
	// maxDirectIPv4Addrs is half of the IPv4 address space (2^31).
	maxDirectIPv4Addrs uint64 = 1 << 31
)

// Action is a local override routing action supported in stage 1 of ADR-0040.
type Action string

const (
	// ActionDirect sends matching traffic directly over the physical interface.
	ActionDirect Action = "direct"
	// ActionTunnel routes matching traffic through the tunnel.
	ActionTunnel Action = "tunnel"
)

// MatchKind identifies which matcher condition caused a rule to match.
type MatchKind string

const (
	// MatchDomain indicates a domain_suffix match.
	MatchDomain MatchKind = "domain_suffix"
	// MatchCIDR indicates an ip_cidr match.
	MatchCIDR MatchKind = "ip_cidr"
)

// Rule is one validated, normalized local override rule.
type Rule struct {
	ID           string
	Index        int
	DomainSuffix []string
	IPCIDR       []netip.Prefix
	Action       Action
}

// Target describes a destination to evaluate against a RuleSet.
type Target struct {
	Domain string
	Addr   netip.Addr
}

// Decision explains the winning match from RuleSet.Match.
type Decision struct {
	RuleIndex int
	RuleID    string
	Source    string
	Action    Action
	MatchKind MatchKind
	Matched   string
}

// RuleSet is an immutable, ordered collection of validated override rules.
type RuleSet struct {
	version int
	rules   []Rule
}

var idnaProfile = idna.New(
	idna.MapForLookup(),
	idna.Transitional(false),
	idna.StrictDomainName(true),
	idna.VerifyDNSLength(true),
)

// Parse validates and compiles a JSON local override rules document.
func Parse(data []byte) (*RuleSet, error) {
	if len(data) == 0 {
		return nil, errors.New("rules: empty input")
	}
	if len(data) > MaxFileBytes {
		return nil, fmt.Errorf("rules: input size %d exceeds limit %d bytes", len(data), MaxFileBytes)
	}
	if !utf8.Valid(data) {
		return nil, errors.New("rules: input is not valid UTF-8")
	}

	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()

	rs, err := decodeRoot(dec)
	if err != nil {
		return nil, err
	}
	if tok, err := dec.Token(); !errors.Is(err, io.EOF) {
		if err != nil {
			return nil, fmt.Errorf("rules: trailing data: %w", err)
		}
		return nil, fmt.Errorf("rules: unexpected trailing token %v", tok)
	}
	return rs, nil
}

// ParseReader reads at most MaxFileBytes+1 bytes from r and calls Parse.
func ParseReader(r io.Reader) (*RuleSet, error) {
	if r == nil {
		return nil, errors.New("rules: nil reader")
	}
	data, err := io.ReadAll(io.LimitReader(r, MaxFileBytes+1))
	if err != nil {
		return nil, fmt.Errorf("rules: read: %w", err)
	}
	return Parse(data)
}

// Version returns the document format version.
func (rs *RuleSet) Version() int {
	if rs == nil {
		return 0
	}
	return rs.version
}

// Len returns the number of rules in the set.
func (rs *RuleSet) Len() int {
	if rs == nil {
		return 0
	}
	return len(rs.rules)
}

// Rules returns a defensive copy of the ordered rules.
func (rs *RuleSet) Rules() []Rule {
	if rs == nil || len(rs.rules) == 0 {
		return nil
	}
	out := make([]Rule, len(rs.rules))
	for i, r := range rs.rules {
		r.DomainSuffix = slices.Clone(r.DomainSuffix)
		r.IPCIDR = slices.Clone(r.IPCIDR)
		out[i] = r
	}
	return out
}

// Match evaluates target against rules in order and returns the first match.
// Within a rule, domain_suffix is checked before ip_cidr. A nil RuleSet
// matches nothing.
func (rs *RuleSet) Match(target Target) (Decision, bool) {
	if rs == nil || len(rs.rules) == 0 {
		return Decision{}, false
	}
	domain, hasDomain := normalizeQueryDomain(target.Domain)
	addr := target.Addr
	hasAddr := addr.IsValid() && addr.Zone() == ""
	if hasAddr {
		addr = addr.Unmap()
	}
	if !hasDomain && !hasAddr {
		return Decision{}, false
	}

	for _, r := range rs.rules {
		if hasDomain {
			for _, suffix := range r.DomainSuffix {
				if domain == suffix || strings.HasSuffix(domain, "."+suffix) {
					return Decision{
						RuleIndex: r.Index,
						RuleID:    r.ID,
						Source:    SourceLocalOverride,
						Action:    r.Action,
						MatchKind: MatchDomain,
						Matched:   suffix,
					}, true
				}
			}
		}
		if hasAddr {
			for _, p := range r.IPCIDR {
				if p.Contains(addr) {
					return Decision{
						RuleIndex: r.Index,
						RuleID:    r.ID,
						Source:    SourceLocalOverride,
						Action:    r.Action,
						MatchKind: MatchCIDR,
						Matched:   p.String(),
					}, true
				}
			}
		}
	}
	return Decision{}, false
}

func decodeRoot(dec *json.Decoder) (*RuleSet, error) {
	if err := expectDelim(dec, '{', "root"); err != nil {
		return nil, err
	}

	var (
		seenVersion bool
		seenRules   bool
		version     int
		parsed      []Rule
		seenKeys    = make(map[string]struct{}, 2)
	)
	for dec.More() {
		key, err := expectKey(dec, "root", seenKeys)
		if err != nil {
			return nil, err
		}
		switch key {
		case "version":
			v, err := expectExactInt(dec, "version")
			if err != nil {
				return nil, err
			}
			if v != FormatVersion {
				return nil, fmt.Errorf("rules: unsupported version %d (want %d)", v, FormatVersion)
			}
			version = v
			seenVersion = true
		case "rules":
			r, err := decodeRulesArray(dec)
			if err != nil {
				return nil, err
			}
			parsed = r
			seenRules = true
		default:
			return nil, fmt.Errorf("rules: unknown field %q", key)
		}
	}
	if err := expectDelim(dec, '}', "root"); err != nil {
		return nil, err
	}
	if !seenVersion {
		return nil, errors.New("rules: missing required field \"version\"")
	}
	if !seenRules {
		return nil, errors.New("rules: missing required field \"rules\"")
	}
	return &RuleSet{
		version: version,
		rules:   parsed,
	}, nil
}

func decodeRulesArray(dec *json.Decoder) ([]Rule, error) {
	if err := expectDelim(dec, '[', "rules"); err != nil {
		return nil, err
	}
	var (
		out           []Rule
		seenIDs       = make(map[string]struct{})
		totalMatchers int
	)
	for idx := 0; dec.More(); idx++ {
		if idx >= MaxRules {
			return nil, fmt.Errorf("rules: rule count exceeds limit %d", MaxRules)
		}
		r, err := decodeRule(dec, idx, seenIDs, &totalMatchers)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	if err := expectDelim(dec, ']', "rules"); err != nil {
		return nil, err
	}
	if err := validateDirectIPv4Coverage(out); err != nil {
		return nil, err
	}
	return out, nil
}

func decodeRule(dec *json.Decoder, idx int, seenIDs map[string]struct{}, totalMatchers *int) (Rule, error) {
	ctx := fmt.Sprintf("rules[%d]", idx)
	if err := expectDelim(dec, '{', ctx); err != nil {
		return Rule{}, err
	}

	var (
		seenKeys   = make(map[string]struct{}, 4)
		seenAction bool
		id         string
		rawDomains []string
		rawCIDRs   []string
		action     Action
	)
	for dec.More() {
		key, err := expectKey(dec, ctx, seenKeys)
		if err != nil {
			return Rule{}, err
		}
		switch key {
		case "id":
			s, err := expectString(dec, ctx+".id")
			if err != nil {
				return Rule{}, err
			}
			if err := validateRuleID(s); err != nil {
				return Rule{}, fmt.Errorf("rules: %s.id: %w", ctx, err)
			}
			if _, dup := seenIDs[s]; dup {
				return Rule{}, fmt.Errorf("rules: %s.id: duplicate rule id %q", ctx, s)
			}
			seenIDs[s] = struct{}{}
			id = s
		case "domain_suffix":
			arr, err := expectStringArray(dec, ctx+".domain_suffix", MaxDomainsPerRule, totalMatchers)
			if err != nil {
				return Rule{}, err
			}
			rawDomains = arr
		case "ip_cidr":
			arr, err := expectStringArray(dec, ctx+".ip_cidr", MaxCIDRsPerRule, totalMatchers)
			if err != nil {
				return Rule{}, err
			}
			rawCIDRs = arr
		case "action":
			s, err := expectString(dec, ctx+".action")
			if err != nil {
				return Rule{}, err
			}
			a, err := parseAction(s)
			if err != nil {
				return Rule{}, fmt.Errorf("rules: %s.action: %w", ctx, err)
			}
			action = a
			seenAction = true
		default:
			return Rule{}, fmt.Errorf("rules: %s: unknown field %q", ctx, key)
		}
	}
	if err := expectDelim(dec, '}', ctx); err != nil {
		return Rule{}, err
	}
	if !seenAction {
		return Rule{}, fmt.Errorf("rules: %s: missing required field \"action\"", ctx)
	}
	if len(rawDomains) == 0 && len(rawCIDRs) == 0 {
		return Rule{}, fmt.Errorf("rules: %s: rule must specify domain_suffix or ip_cidr", ctx)
	}

	domains, err := normalizeDomains(rawDomains, action, ctx+".domain_suffix")
	if err != nil {
		return Rule{}, err
	}
	cidrs, err := normalizeCIDRs(rawCIDRs, action, ctx+".ip_cidr")
	if err != nil {
		return Rule{}, err
	}

	return Rule{
		ID:           id,
		Index:        idx,
		DomainSuffix: domains,
		IPCIDR:       cidrs,
		Action:       action,
	}, nil
}

func parseAction(s string) (Action, error) {
	switch Action(s) {
	case ActionDirect:
		return ActionDirect, nil
	case ActionTunnel:
		return ActionTunnel, nil
	default:
		return "", fmt.Errorf("unsupported action %q (allowed: direct, tunnel)", s)
	}
}

func validateRuleID(id string) error {
	if id == "" {
		return errors.New("must not be empty")
	}
	if len(id) > MaxRuleIDBytes {
		return fmt.Errorf("length %d exceeds limit %d", len(id), MaxRuleIDBytes)
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		ok := (c >= 'a' && c <= 'z') ||
			(c >= 'A' && c <= 'Z') ||
			(c >= '0' && c <= '9') ||
			c == '.' || c == '_' || c == '-' || c == ':'
		if !ok {
			return fmt.Errorf("invalid character %q", c)
		}
	}
	return nil
}

func normalizeDomains(raw []string, action Action, ctx string) ([]string, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	seen := make(map[string]struct{}, len(raw))
	out := make([]string, 0, len(raw))
	for i, s := range raw {
		d, err := normalizeDomainSuffix(s, action)
		if err != nil {
			return nil, fmt.Errorf("rules: %s[%d]: %w", ctx, i, err)
		}
		if _, dup := seen[d]; dup {
			continue
		}
		seen[d] = struct{}{}
		out = append(out, d)
	}
	return out, nil
}

func normalizeDomainSuffix(s string, action Action) (string, error) {
	s = strings.TrimSpace(s)
	switch {
	case strings.HasPrefix(s, "*."):
		s = s[2:]
	case strings.HasPrefix(s, "."):
		s = s[1:]
	}
	s = strings.TrimSuffix(s, ".")
	if s == "" {
		return "", errors.New("empty domain suffix")
	}
	a, err := idnaProfile.ToASCII(s)
	if err != nil || a == "" || strings.ContainsAny(a, " \t/:*") {
		return "", fmt.Errorf("invalid domain %q", s)
	}
	if len(a) > MaxDomainLen {
		return "", fmt.Errorf("domain %q exceeds limit %d bytes", s, MaxDomainLen)
	}
	if _, err := netip.ParseAddr(a); err == nil {
		return "", fmt.Errorf("IP literal %q is not a valid domain suffix", s)
	}
	if action == ActionDirect && !strings.Contains(a, ".") {
		return "", fmt.Errorf("single-label domain suffix %q is too broad for a direct rule", a)
	}
	return a, nil
}

// NormalizeQueryDomain normalizes a destination domain for matching and
// rejects empty strings, leading dots, whitespace/URL/wildcard characters,
// overlong names, IP literals, and invalid IDNA labels.
func NormalizeQueryDomain(s string) (string, error) {
	s = strings.TrimSpace(s)
	s = strings.TrimSuffix(s, ".")
	if s == "" || strings.HasPrefix(s, ".") || strings.ContainsAny(s, " \t/:*") {
		return "", fmt.Errorf("rules: invalid domain %q", s)
	}
	a, err := idnaProfile.ToASCII(s)
	if err != nil || a == "" || len(a) > MaxDomainLen {
		return "", fmt.Errorf("rules: invalid domain %q", s)
	}
	if _, err := netip.ParseAddr(a); err == nil {
		return "", fmt.Errorf("rules: IP literal %q is not a valid domain", s)
	}
	return a, nil
}

func normalizeQueryDomain(s string) (string, bool) {
	a, err := NormalizeQueryDomain(s)
	return a, err == nil
}

func normalizeCIDRs(raw []string, action Action, ctx string) ([]netip.Prefix, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	seen := make(map[netip.Prefix]struct{}, len(raw))
	out := make([]netip.Prefix, 0, len(raw))
	for i, s := range raw {
		p, err := normalizeCIDR(s, action)
		if err != nil {
			return nil, fmt.Errorf("rules: %s[%d]: %w", ctx, i, err)
		}
		if _, dup := seen[p]; dup {
			continue
		}
		seen[p] = struct{}{}
		out = append(out, p)
	}
	return out, nil
}

func normalizeCIDR(s string, action Action) (netip.Prefix, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return netip.Prefix{}, errors.New("empty CIDR")
	}
	var p netip.Prefix
	if !strings.Contains(s, "/") {
		a, err := netip.ParseAddr(s)
		if err != nil {
			return netip.Prefix{}, fmt.Errorf("invalid address %q: %w", s, err)
		}
		if a.Zone() != "" {
			return netip.Prefix{}, fmt.Errorf("address %q must not include zone", s)
		}
		a = a.Unmap()
		p = netip.PrefixFrom(a, a.BitLen())
	} else {
		parsed, err := netip.ParsePrefix(s)
		if err != nil {
			return netip.Prefix{}, fmt.Errorf("invalid CIDR %q: %w", s, err)
		}
		if parsed.Addr().Zone() != "" {
			return netip.Prefix{}, fmt.Errorf("CIDR %q must not include zone", s)
		}
		if parsed.Addr().Is4In6() {
			return netip.Prefix{}, fmt.Errorf("IPv4-mapped IPv6 CIDR %q is not supported", s)
		}
		p = parsed.Masked()
	}
	if action == ActionDirect {
		if p.Bits() == 0 {
			return netip.Prefix{}, fmt.Errorf("prefix %s would send all traffic direct", p)
		}
		if p.Addr().Is4() && p.Bits() < MinDirectIPv4Bits {
			return netip.Prefix{}, fmt.Errorf("prefix %s is broader than minimum /%d for a direct rule", p, MinDirectIPv4Bits)
		}
		if p.Addr().Is6() && p.Bits() < MinDirectIPv6Bits {
			return netip.Prefix{}, fmt.Errorf("prefix %s is broader than minimum /%d for a direct rule", p, MinDirectIPv6Bits)
		}
	}
	return p, nil
}

type ipv4Range struct {
	start uint64
	end   uint64 // exclusive, at most 1<<32
}

// validateDirectIPv4Coverage rejects documents whose direct IPv4 CIDRs, taken
// together (after merging overlaps), cover more than half of IPv4 space.
func validateDirectIPv4Coverage(parsed []Rule) error {
	var ranges []ipv4Range
	for _, r := range parsed {
		if r.Action != ActionDirect {
			continue
		}
		for _, p := range r.IPCIDR {
			if !p.Addr().Is4() {
				continue
			}
			a := p.Addr().As4()
			start := uint64(binary.BigEndian.Uint32(a[:]))
			size := uint64(1) << (32 - p.Bits())
			ranges = append(ranges, ipv4Range{start: start, end: start + size})
		}
	}
	if len(ranges) == 0 {
		return nil
	}
	slices.SortFunc(ranges, func(a, b ipv4Range) int {
		if a.start < b.start {
			return -1
		}
		if a.start > b.start {
			return 1
		}
		if a.end < b.end {
			return -1
		}
		if a.end > b.end {
			return 1
		}
		return 0
	})
	curStart, curEnd := ranges[0].start, ranges[0].end
	var covered uint64
	for _, r := range ranges[1:] {
		if r.start <= curEnd {
			if r.end > curEnd {
				curEnd = r.end
			}
			continue
		}
		covered += curEnd - curStart
		if covered > maxDirectIPv4Addrs {
			return fmt.Errorf("rules: direct IPv4 CIDRs cover more than half of IPv4 address space (%d/%d addresses)", covered, uint64(1)<<32)
		}
		curStart, curEnd = r.start, r.end
	}
	covered += curEnd - curStart
	if covered > maxDirectIPv4Addrs {
		return fmt.Errorf("rules: direct IPv4 CIDRs cover more than half of IPv4 address space (%d/%d addresses)", covered, uint64(1)<<32)
	}
	return nil
}

func expectDelim(dec *json.Decoder, want json.Delim, ctx string) error {
	tok, err := dec.Token()
	if err != nil {
		return fmt.Errorf("rules: %s: %w", ctx, err)
	}
	d, ok := tok.(json.Delim)
	if !ok || d != want {
		return fmt.Errorf("rules: %s: expected %q, got %v", ctx, want, tok)
	}
	return nil
}

func expectKey(dec *json.Decoder, ctx string, seen map[string]struct{}) (string, error) {
	tok, err := dec.Token()
	if err != nil {
		return "", fmt.Errorf("rules: %s: %w", ctx, err)
	}
	key, ok := tok.(string)
	if !ok {
		return "", fmt.Errorf("rules: %s: expected object key, got %v", ctx, tok)
	}
	if _, dup := seen[key]; dup {
		return "", fmt.Errorf("rules: %s: duplicate field %q", ctx, key)
	}
	seen[key] = struct{}{}
	return key, nil
}

func expectString(dec *json.Decoder, ctx string) (string, error) {
	tok, err := dec.Token()
	if err != nil {
		return "", fmt.Errorf("rules: %s: %w", ctx, err)
	}
	s, ok := tok.(string)
	if !ok {
		return "", fmt.Errorf("rules: %s: expected string, got %v", ctx, tok)
	}
	return s, nil
}

func expectExactInt(dec *json.Decoder, ctx string) (int, error) {
	tok, err := dec.Token()
	if err != nil {
		return 0, fmt.Errorf("rules: %s: %w", ctx, err)
	}
	num, ok := tok.(json.Number)
	if !ok {
		return 0, fmt.Errorf("rules: %s: expected integer, got %v", ctx, tok)
	}
	s := num.String()
	if s == "" {
		return 0, fmt.Errorf("rules: %s: empty number", ctx)
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, fmt.Errorf("rules: %s: expected non-negative integer, got %q", ctx, s)
		}
	}
	if len(s) > 9 {
		return 0, fmt.Errorf("rules: %s: integer %q out of range", ctx, s)
	}
	val := 0
	for i := 0; i < len(s); i++ {
		val = val*10 + int(s[i]-'0')
	}
	return val, nil
}

func expectStringArray(dec *json.Decoder, ctx string, limit int, totalMatchers *int) ([]string, error) {
	if err := expectDelim(dec, '[', ctx); err != nil {
		return nil, err
	}
	var out []string
	for i := 0; dec.More(); i++ {
		if i >= limit {
			return nil, fmt.Errorf("rules: %s: entry count exceeds limit %d", ctx, limit)
		}
		if *totalMatchers >= MaxTotalMatchers {
			return nil, fmt.Errorf("rules: total matcher count exceeds limit %d", MaxTotalMatchers)
		}
		s, err := expectString(dec, fmt.Sprintf("%s[%d]", ctx, i))
		if err != nil {
			return nil, err
		}
		out = append(out, s)
		*totalMatchers++
	}
	if err := expectDelim(dec, ']', ctx); err != nil {
		return nil, err
	}
	return out, nil
}

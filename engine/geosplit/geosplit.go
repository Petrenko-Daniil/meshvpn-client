// Package geosplit holds the geo-split lists of the system-wide client
// (docs/CLIENT.md §11.6): destinations that leave DIRECT through the
// physical interface instead of the tunnel.
//
// Two text files describe the split, both one entry per line with "#"
// comments:
//
//	ru-cidr.txt     IPv4/IPv6 prefixes or bare addresses
//	ru-domains.txt  domain suffixes ("example.ru" matches it and every
//	                name under it); Unicode names become punycode
//
// Defaults are compiled in (data/); a file of the same name in the
// override directory replaces the default list as a whole. The engine
// consumes the lists as two sing-box "source" rule-set files written by
// WriteRuleSets: it watches them, so rewriting them (on SIGHUP) reloads the
// split without restarting the engine.
package geosplit

import (
	"bufio"
	"bytes"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"golang.org/x/net/idna"
)

// File names of the lists, in the override directory and in data/.
const (
	CIDRFile   = "ru-cidr.txt"
	DomainFile = "ru-domains.txt"
)

// File names of the rendered rule sets (see WriteRuleSets).
const (
	IPRuleSetFile     = "geo-ip.json"
	DomainRuleSetFile = "geo-domain.json"
)

//go:embed data/ru-cidr.txt data/ru-domains.txt
var defaults embed.FS

// Lists is one parsed geo-split.
type Lists struct {
	// CIDRs are masked, sorted and deduplicated.
	CIDRs []netip.Prefix
	// Domains are lower-case ASCII (punycode) suffixes, sorted and
	// deduplicated.
	Domains []string
	// Sources say where each list came from ("default" or a file path).
	CIDRSource, DomainSource string
}

// IPv4 returns the IPv4 prefixes only (IPv6 is blocked by the kill switch
// unless the paths carry it).
func (l Lists) IPv4() []netip.Prefix {
	var out []netip.Prefix
	for _, p := range l.CIDRs {
		if p.Addr().Is4() {
			out = append(out, p)
		}
	}
	return out
}

// Load reads the lists: a file in dir (if dir is not empty and the file
// exists) replaces the compiled-in default of the same name. An empty list
// is an error: an override that matches nothing is almost surely a broken
// download, and a split with no entries should be disabled instead.
func Load(dir string) (Lists, error) {
	var l Lists
	var err error
	cidrData, cidrSrc, err := read(dir, CIDRFile)
	if err != nil {
		return l, err
	}
	domData, domSrc, err := read(dir, DomainFile)
	if err != nil {
		return l, err
	}
	if l.CIDRs, err = ParseCIDRs(bytes.NewReader(cidrData)); err != nil {
		return l, fmt.Errorf("geosplit: %s: %w", cidrSrc, err)
	}
	if l.Domains, err = ParseDomains(bytes.NewReader(domData)); err != nil {
		return l, fmt.Errorf("geosplit: %s: %w", domSrc, err)
	}
	if len(l.CIDRs) == 0 && len(l.Domains) == 0 {
		return l, errors.New("geosplit: both lists are empty")
	}
	l.CIDRSource, l.DomainSource = cidrSrc, domSrc
	return l, nil
}

func read(dir, name string) ([]byte, string, error) {
	if dir != "" {
		p := filepath.Join(dir, name)
		b, err := os.ReadFile(p) //nolint:gosec // operator-provided path
		if err == nil {
			return b, p, nil
		}
		if !errors.Is(err, fs.ErrNotExist) {
			return nil, p, fmt.Errorf("geosplit: %w", err)
		}
	}
	b, err := defaults.ReadFile("data/" + name)
	return b, "default", err
}

// lines yields the trimmed, comment-free, non-empty lines with numbers.
func lines(r io.Reader, f func(n int, s string) error) error {
	sc := bufio.NewScanner(r)
	n := 0
	for sc.Scan() {
		n++
		s := sc.Text()
		if i := strings.IndexByte(s, '#'); i >= 0 {
			s = s[:i]
		}
		if s = strings.TrimSpace(s); s == "" {
			continue
		}
		if err := f(n, s); err != nil {
			return err
		}
	}
	return sc.Err()
}

// ParseCIDRs parses a CIDR list: one prefix ("192.0.2.0/24") or bare
// address (a /32 or /128) per line.
func ParseCIDRs(r io.Reader) ([]netip.Prefix, error) {
	var out []netip.Prefix
	err := lines(r, func(n int, s string) error {
		if !strings.Contains(s, "/") {
			a, err := netip.ParseAddr(s)
			if err != nil {
				return fmt.Errorf("line %d: %w", n, err)
			}
			a = a.Unmap()
			out = append(out, netip.PrefixFrom(a, a.BitLen()))
			return nil
		}
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return fmt.Errorf("line %d: %w", n, err)
		}
		if p.Bits() == 0 {
			return fmt.Errorf("line %d: %v would send everything direct", n, p)
		}
		out = append(out, p.Masked())
		return nil
	})
	if err != nil {
		return nil, err
	}
	slices.SortFunc(out, func(a, b netip.Prefix) int {
		if c := a.Addr().Compare(b.Addr()); c != 0 {
			return c
		}
		return a.Bits() - b.Bits()
	})
	return slices.Compact(out), nil
}

var idnaProfile = idna.New(idna.MapForLookup(), idna.Transitional(false), idna.StrictDomainName(true), idna.VerifyDNSLength(true))

// ParseDomains parses a domain-suffix list. A leading "." or "*." is
// dropped; names are lower-cased and converted to punycode.
func ParseDomains(r io.Reader) ([]string, error) {
	var out []string
	err := lines(r, func(n int, s string) error {
		s = strings.TrimPrefix(strings.TrimPrefix(s, "*"), ".")
		s = strings.TrimSuffix(s, ".")
		a, err := idnaProfile.ToASCII(s)
		if err != nil || a == "" || strings.ContainsAny(a, " \t/:") {
			return fmt.Errorf("line %d: invalid domain %q", n, s)
		}
		out = append(out, a)
		return nil
	})
	if err != nil {
		return nil, err
	}
	slices.Sort(out)
	return slices.Compact(out), nil
}

// RuleSets renders the two sing-box "source" rule sets: destination IPv4
// prefixes and domain suffixes. IPv6 prefixes are left out unless ipv6 is
// set.
func (l Lists) RuleSets(ipv6 bool) (ip, domain []byte, err error) {
	cidrs := l.CIDRs
	if !ipv6 {
		cidrs = l.IPv4()
	}
	ipStr := make([]string, len(cidrs))
	for i, p := range cidrs {
		ipStr[i] = p.String()
	}
	// A rule set with no rule matches nothing; an empty ip_cidr item is
	// rejected by sing-box, so an empty list renders no rule at all.
	render := func(key string, items []string) ([]byte, error) {
		rules := []any{}
		if len(items) > 0 {
			rules = append(rules, map[string]any{key: items})
		}
		return json.Marshal(map[string]any{"version": 3, "rules": rules})
	}
	if ip, err = render("ip_cidr", ipStr); err != nil {
		return nil, nil, err
	}
	if domain, err = render("domain_suffix", l.Domains); err != nil {
		return nil, nil, err
	}
	return ip, domain, nil
}

// WriteRuleSets writes the rule sets into dir (created if missing) and
// returns their paths. Each file is replaced atomically (write + rename),
// so the engine's file watcher never reads a partial file.
func WriteRuleSets(dir string, l Lists, ipv6 bool) (ipPath, domainPath string, err error) {
	ip, domain, err := l.RuleSets(ipv6)
	if err != nil {
		return "", "", err
	}
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return "", "", fmt.Errorf("geosplit: %w", err)
	}
	ipPath, domainPath = filepath.Join(dir, IPRuleSetFile), filepath.Join(dir, DomainRuleSetFile)
	if err := writeAtomic(ipPath, ip); err != nil {
		return "", "", err
	}
	if err := writeAtomic(domainPath, domain); err != nil {
		return "", "", err
	}
	return ipPath, domainPath, nil
}

func writeAtomic(path string, data []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".*")
	if err != nil {
		return fmt.Errorf("geosplit: %w", err)
	}
	_, werr := tmp.Write(data)
	cerr := tmp.Close()
	if err := errors.Join(werr, cerr); err != nil {
		_ = os.Remove(tmp.Name())
		return fmt.Errorf("geosplit: write %s: %w", path, err)
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		_ = os.Remove(tmp.Name())
		return fmt.Errorf("geosplit: %w", err)
	}
	return nil
}

package pathconf

import (
	"encoding/base64"
	"errors"
	"fmt"
	"net/netip"
	"strings"

	"meshvpn.local/core/bundle"
)

// TrAWG is the transport profile id of an AmneziaWG (or plain WireGuard)
// entry: a sing-box-lx userspace WireGuard endpoint used as a hop.
const TrAWG = "awg"

// AWG defaults and limits (spec/bundle/README.md, AmneziaWG transport params).
const (
	awgDefaultMTU = 1420
	awgMinMTU     = 1280
	awgMaxMTU     = 1500
	awgKeepalive  = 25 // seconds, as core/compile AWGKeepalive
)

// awgObfsKeys are the AWG v1.0 obfuscation parameters, in emission order.
var awgObfsKeys = []string{"jc", "jmin", "jmax", "s1", "s2", "h1", "h2", "h3", "h4"}

// errAWGNotBuilt is returned for awg entries by a client built without the
// AWG engine tags.
var errAWGNotBuilt = errors.New("awg entry needs a client built with tags " + awgBuildTags)

const awgBuildTags = "with_wireguard,with_awg,with_gvisor"

// awgEndpoint maps an awg entry and its NodeCred (X25519 private key and
// tunnel addresses) to a sing-box-lx WireGuard endpoint hop. The endpoint is
// always userspace (system=false, gVisor netstack): it never creates a host
// interface or routes.
func awgEndpoint(ipStr string, port uint16, nc bundle.NodeCred, params map[string]bundle.Scalar) (map[string]any, string, bool, error) {
	if !awgSupported {
		return nil, "", false, errAWGNotBuilt
	}
	if len(nc.Secret) != 32 {
		return nil, "", false, fmt.Errorf("awg secret must be 32 bytes, got %d", len(nc.Secret))
	}
	var addrs []string
	if len(nc.Addr4) > 0 {
		a, ok := netip.AddrFromSlice(nc.Addr4)
		if !ok || !a.Is4() {
			return nil, "", false, errors.New("awg Addr4 must be 4 bytes")
		}
		addrs = append(addrs, netip.PrefixFrom(a, 32).String())
	}
	if len(nc.Addr6) > 0 {
		a, ok := netip.AddrFromSlice(nc.Addr6)
		if !ok || !a.Is6() || len(nc.Addr6) != 16 {
			return nil, "", false, errors.New("awg Addr6 must be 16 bytes")
		}
		addrs = append(addrs, netip.PrefixFrom(a, 128).String())
	}
	if len(addrs) == 0 {
		return nil, "", false, errors.New("awg credential has no tunnel address (Addr4/Addr6)")
	}
	pbk, hasPBK, err := paramBytes(params, "pbk")
	if err != nil {
		return nil, "", false, fmt.Errorf("awg %w", err)
	}
	if !hasPBK || len(pbk) != 32 {
		return nil, "", false, errors.New("awg requires 32-byte pbk")
	}
	mtu, hasMTU, err := paramUint(params, "mtu")
	if err != nil {
		return nil, "", false, fmt.Errorf("awg %w", err)
	}
	if !hasMTU {
		mtu = awgDefaultMTU
	}
	if mtu < awgMinMTU || mtu > awgMaxMTU {
		return nil, "", false, fmt.Errorf("awg mtu %d out of range %d..%d", mtu, awgMinMTU, awgMaxMTU)
	}
	if err := checkAWGDNS(params); err != nil {
		return nil, "", false, err
	}

	ep := map[string]any{
		"type":        "wireguard",
		"system":      false,
		"mtu":         mtu,
		"address":     addrs,
		"private_key": base64.StdEncoding.EncodeToString(nc.Secret),
		"peers": []any{map[string]any{
			"address":                       ipStr,
			"port":                          port,
			"public_key":                    base64.StdEncoding.EncodeToString(pbk),
			"allowed_ips":                   []string{"0.0.0.0/0", "::/0"},
			"persistent_keepalive_interval": awgKeepalive,
		}},
	}
	obfs, err := awgObfs(params)
	if err != nil {
		return nil, "", false, err
	}
	for k, v := range obfs {
		ep[k] = v
	}
	return ep, TrAWG, true, nil
}

// awgObfs reads and checks the AWG v1.0 parameters (all or none, per the
// spec ranges). All-zero values mean plain WireGuard framing and are
// omitted.
func awgObfs(params map[string]bundle.Scalar) (map[string]uint64, error) {
	vals := map[string]uint64{}
	for _, k := range awgObfsKeys {
		v, ok, err := paramUint(params, k)
		if err != nil {
			return nil, fmt.Errorf("awg %w", err)
		}
		if ok {
			vals[k] = v
		}
	}
	if len(vals) == 0 {
		return nil, nil
	}
	if len(vals) != len(awgObfsKeys) {
		return nil, errors.New("awg obfuscation needs all of jc, jmin, jmax, s1, s2, h1..h4")
	}
	jc, jmin, jmax, s1, s2 := vals["jc"], vals["jmin"], vals["jmax"], vals["s1"], vals["s2"]
	switch {
	case jc > 128:
		return nil, fmt.Errorf("awg jc %d > 128", jc)
	case jc > 0 && (jmax == 0 || jmax > 1280 || jmin > jmax):
		return nil, fmt.Errorf("awg junk sizes jmin=%d jmax=%d invalid", jmin, jmax)
	case s1 > 1132 || s2 > 1188 || s1+56 == s2:
		return nil, fmt.Errorf("awg padding s1=%d s2=%d invalid", s1, s2)
	}
	hs := []uint64{vals["h1"], vals["h2"], vals["h3"], vals["h4"]}
	allZero := true
	for i, h := range hs {
		if h > 1<<32-1 {
			return nil, fmt.Errorf("awg h%d %d exceeds uint32", i+1, h)
		}
		if h != 0 {
			allZero = false
		}
	}
	if !allZero {
		for i, h := range hs {
			if h < 5 {
				return nil, fmt.Errorf("awg h%d must be >= 5", i+1)
			}
			for _, o := range hs[:i] {
				if o == h {
					return nil, errors.New("awg h1..h4 must be pairwise distinct")
				}
			}
		}
	}
	out := map[string]uint64{}
	for k, v := range vals {
		if v != 0 {
			out[k] = v
		}
	}
	return out, nil
}

// checkAWGDNS validates the optional tunnel resolver list. The engine does
// not use it: the client resolves names through its own DNS path.
func checkAWGDNS(params map[string]bundle.Scalar) error {
	raw, _, err := paramText(params, "dns")
	if err != nil {
		return fmt.Errorf("awg %w", err)
	}
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	for _, part := range strings.Split(raw, ",") {
		s := strings.TrimSpace(part)
		if a, err := netip.ParseAddr(s); err != nil || a.Zone() != "" {
			return fmt.Errorf("awg dns: invalid address %q", s)
		}
	}
	return nil
}

func paramUint(m map[string]bundle.Scalar, key string) (uint64, bool, error) {
	sc, ok := m[key]
	if !ok {
		return 0, false, nil
	}
	u, ok := sc.Value().(uint64)
	if !ok {
		return 0, true, fmt.Errorf("param %q must be uint", key)
	}
	return u, true, nil
}

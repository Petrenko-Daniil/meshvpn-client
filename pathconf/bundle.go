package pathconf

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"meshvpn.local/core/bundle"
	"meshvpn.local/core/path"
)

// FromBundle converts a verified ClientView and its opened DeviceCreds into a
// pathconf.File at nowHLC, filtering expired soft state via bundle.Effective
// and bundle.EffectiveCreds (spec/bundle/README.md §7).
//
// Gap note: pathconf.File currently represents single-hop entry paths (v0),
// and AWG entries are skipped because client/engine only builds sing-box
// outbounds (WireGuard/AWG requires endpoint support and with_wireguard/with_awg
// build tags). Leaf-cert SHA-256 pinning (pin) without spki is also rejected
// because sing-box outbounds only pin SPKI via certificate_public_key_sha256.
func FromBundle(view *bundle.ClientView, creds *bundle.DeviceCreds, nowHLC uint64) (*File, error) {
	if view == nil {
		return nil, errors.New("pathconf: nil ClientView")
	}
	if creds == nil {
		return nil, errors.New("pathconf: nil DeviceCreds")
	}
	eff := bundle.Effective(view, nowHLC)
	effCreds := bundle.EffectiveCreds(creds, nowHLC)

	credByTarget := make(map[string]bundle.NodeCred, len(effCreds.Creds))
	for _, c := range effCreds.Creds {
		credByTarget[string(c.Target)] = c
	}

	priorByEntry := make(map[string]int, len(eff.Paths))
	for _, p := range eff.Paths {
		if p.Estimate == nil {
			continue
		}
		k := string(p.Entry)
		ms := int(p.Estimate.RTTp50)
		if prev, ok := priorByEntry[k]; !ok || ms < prev {
			priorByEntry[k] = ms
		}
	}

	f := &File{
		Version: Version,
		Probe:   probeFromView(eff),
	}

	var firstErr error
	for i, ep := range eff.Entries {
		nc, ok := credByTarget[string(ep.Ref)]
		if !ok {
			continue
		}
		ob, profile, udp, err := entryOutbound(ep, nc)
		if err != nil {
			if firstErr == nil {
				firstErr = fmt.Errorf("entry %s: %w", formatRef(ep.Ref), err)
			}
			continue
		}
		rawOb, err := json.Marshal(ob)
		if err != nil {
			return nil, fmt.Errorf("pathconf: marshal outbound for %s: %w", formatRef(ep.Ref), err)
		}
		prior := 100 + 50*i
		if p, ok := priorByEntry[string(ep.Node)]; ok {
			prior = p
		}
		f.Paths = append(f.Paths, Entry{
			ID:        path.PathID(formatRef(ep.Ref)),
			Entry:     formatRef(ep.Node),
			Transport: profile,
			PriorMS:   prior,
			UDP:       udp,
			Warm:      eff.Tactics.WarmStandby,
			Outbound:  rawOb,
		})
	}
	if len(f.Paths) == 0 {
		if firstErr != nil {
			return nil, fmt.Errorf("pathconf: no usable entries in bundle (%w)", firstErr)
		}
		return nil, errors.New("pathconf: bundle has no effective entries with credentials")
	}
	if err := f.Validate(); err != nil {
		return nil, fmt.Errorf("pathconf: compiled bundle view: %w", err)
	}
	return f, nil
}

func probeFromView(v *bundle.ClientView) Probe {
	if v.ProbeSink == nil {
		return Probe{}
	}
	var host string
	if addr, ok := netip.AddrFromSlice(v.ProbeSink.Address); ok {
		host = addr.Unmap().String()
	} else {
		for _, n := range v.Nodes {
			if n.Caps&4 != 0 { // bit 2 = exit (spec/bundle/README.md §4.2)
				if addr, ok := netip.AddrFromSlice(n.Overlay); ok {
					host = addr.Unmap().String()
					break
				}
			}
		}
	}
	if host == "" {
		host = "127.0.0.1"
	}
	p := Probe{
		Target: net.JoinHostPort(host, strconv.Itoa(int(v.ProbeSink.Port))),
	}
	paths := v.ProbeSink.EffectivePaths()
	switch {
	case slices.Contains(paths, "/generate_204"):
		p.LightPath = "/generate_204"
	case slices.Contains(paths, "/ping"):
		p.LightPath = "/ping"
	}
	if slices.Contains(paths, "/bytes/<n>") {
		p.DeepPath = "/bytes/%d"
	}
	return p
}

func entryOutbound(ep bundle.EntryPoint, nc bundle.NodeCred) (map[string]any, string, bool, error) {
	addr, ok := netip.AddrFromSlice(ep.Address)
	if !ok {
		return nil, "", false, errors.New("invalid entry IP address")
	}
	ipStr := addr.Unmap().String()
	params := ep.Transport.Params

	switch ep.Transport.Protocol {
	case "vless":
		return vlessOutbound(ipStr, ep.Port, nc.Secret, params)
	case "hysteria2":
		return hysteria2Outbound(ipStr, ep.Port, nc.Secret, params)
	case "trojan":
		return trojanOutbound(ipStr, ep.Port, nc.Secret, params)
	case "awg":
		return nil, "", false, errors.New("awg is not supported by client/engine (requires sing-box endpoint support and with_wireguard,with_awg build tags)")
	default:
		return nil, "", false, fmt.Errorf("unsupported entry protocol %q", ep.Transport.Protocol)
	}
}

func vlessOutbound(ipStr string, port uint16, secret []byte, params map[string]bundle.Scalar) (map[string]any, string, bool, error) {
	uuidStr, err := formatUUID(secret)
	if err != nil {
		return nil, "", false, err
	}
	ob := map[string]any{
		"type":        "vless",
		"server":      ipStr,
		"server_port": port,
		"uuid":        uuidStr,
	}
	network, _, err := paramText(params, "network")
	if err != nil {
		return nil, "", false, err
	}
	security, _, err := paramText(params, "security")
	if err != nil {
		return nil, "", false, err
	}
	flow, _, err := paramText(params, "flow")
	if err != nil {
		return nil, "", false, err
	}

	if network == "xhttp" {
		if flow != "" {
			return nil, "", false, errors.New("vless xhttp must not set flow")
		}
		switch security {
		case "reality":
			tlsObj, err := buildRealityTLS(params)
			if err != nil {
				return nil, "", false, err
			}
			ob["tls"] = tlsObj
		case "tls":
			tlsObj := map[string]any{"enabled": true}
			sni, _, err := paramText(params, "sni")
			if err != nil {
				return nil, "", false, err
			}
			if sni != "" {
				tlsObj["server_name"] = sni
			}
			fp, _, err := paramText(params, "fp")
			if err != nil {
				return nil, "", false, err
			}
			if fp != "" {
				tlsObj["utls"] = map[string]any{"enabled": true, "fingerprint": fp}
			}
			ob["tls"] = tlsObj
		default:
			return nil, "", false, fmt.Errorf("vless xhttp unsupported security %q", security)
		}
		xPath, _, err := paramText(params, "path")
		if err != nil {
			return nil, "", false, err
		}
		if xPath == "" {
			xPath = "/"
		} else if !strings.HasPrefix(xPath, "/") {
			return nil, "", false, fmt.Errorf("vless xhttp path %q must start with '/'", xPath)
		}
		mode, _, err := paramText(params, "mode")
		if err != nil {
			return nil, "", false, err
		}
		if mode == "" {
			mode = "packet-up"
		}
		if mode != "stream-up" && mode != "packet-up" {
			return nil, "", false, fmt.Errorf("vless xhttp unsupported mode %q", mode)
		}
		ob["transport"] = map[string]any{
			"type": "xhttp",
			"path": xPath,
			"mode": mode,
		}
		return ob, "xhttp-" + mode, false, nil
	}

	if network != "" {
		return nil, "", false, fmt.Errorf("vless unsupported network %q", network)
	}
	if security != "reality" {
		return nil, "", false, fmt.Errorf("vless requires security=reality, got %q", security)
	}
	tlsObj, err := buildRealityTLS(params)
	if err != nil {
		return nil, "", false, err
	}
	ob["tls"] = tlsObj
	if flow == "" {
		flow = "xtls-rprx-vision"
	}
	if flow != "xtls-rprx-vision" {
		return nil, "", false, fmt.Errorf("vless requires flow=xtls-rprx-vision, got %q", flow)
	}
	ob["flow"] = flow
	return ob, TrRealityVision, false, nil
}

func buildRealityTLS(params map[string]bundle.Scalar) (map[string]any, error) {
	sni, _, err := paramText(params, "sni")
	if err != nil {
		return nil, err
	}
	if sni == "" {
		return nil, errors.New("reality requires sni")
	}
	fp, _, err := paramText(params, "fp")
	if err != nil {
		return nil, err
	}
	if fp == "" {
		fp = "chrome"
	}
	pbk, hasPBK, err := paramBytes(params, "pbk")
	if err != nil {
		return nil, err
	}
	if !hasPBK || len(pbk) != 32 {
		return nil, errors.New("reality requires 32-byte pbk")
	}
	sid, hasSID, err := paramBytes(params, "sid")
	if err != nil {
		return nil, err
	}
	if !hasSID || len(sid) < 1 || len(sid) > 8 {
		return nil, errors.New("reality requires 1..8-byte sid")
	}
	return map[string]any{
		"enabled":     true,
		"server_name": sni,
		"utls":        map[string]any{"enabled": true, "fingerprint": fp},
		"reality": map[string]any{
			"enabled":    true,
			"public_key": base64.RawURLEncoding.EncodeToString(pbk),
			"short_id":   hex.EncodeToString(sid),
		},
	}, nil
}

func hysteria2Outbound(ipStr string, port uint16, secret []byte, params map[string]bundle.Scalar) (map[string]any, string, bool, error) {
	ob := map[string]any{
		"type":        "hysteria2",
		"server":      ipStr,
		"server_port": port,
		"password":    formatPassword(secret),
	}
	tlsObj := map[string]any{
		"enabled": true,
		"alpn":    []string{"h3"},
	}
	sni, _, err := paramText(params, "sni")
	if err != nil {
		return nil, "", false, err
	}
	if sni != "" {
		tlsObj["server_name"] = sni
	}
	if err := applyTLSPins(tlsObj, params, "hysteria2", true); err != nil {
		return nil, "", false, err
	}
	ob["tls"] = tlsObj

	obfs, _, err := paramText(params, "obfs")
	if err != nil {
		return nil, "", false, err
	}
	obfsPwd, _, err := paramText(params, "obfs_password")
	if err != nil {
		return nil, "", false, err
	}
	switch obfs {
	case "":
		if obfsPwd != "" {
			return nil, "", false, errors.New("hysteria2 obfs_password set without obfs=salamander")
		}
	case "salamander":
		if obfsPwd == "" {
			return nil, "", false, errors.New("hysteria2 obfs=salamander requires obfs_password")
		}
		ob["obfs"] = map[string]any{"type": "salamander", "password": obfsPwd}
	default:
		return nil, "", false, fmt.Errorf("hysteria2 unsupported obfs %q", obfs)
	}
	return ob, TrHysteria2, true, nil
}

func trojanOutbound(ipStr string, port uint16, secret []byte, params map[string]bundle.Scalar) (map[string]any, string, bool, error) {
	ob := map[string]any{
		"type":        "trojan",
		"server":      ipStr,
		"server_port": port,
		"password":    formatPassword(secret),
	}
	tlsObj := map[string]any{"enabled": true}
	sni, _, err := paramText(params, "sni")
	if err != nil {
		return nil, "", false, err
	}
	if sni != "" {
		tlsObj["server_name"] = sni
	}
	fp, _, err := paramText(params, "fp")
	if err != nil {
		return nil, "", false, err
	}
	if fp != "" {
		tlsObj["utls"] = map[string]any{"enabled": true, "fingerprint": fp}
	}
	if err := applyTLSPins(tlsObj, params, "trojan", false); err != nil {
		return nil, "", false, err
	}
	ob["tls"] = tlsObj
	return ob, "trojan", false, nil
}

func applyTLSPins(tlsObj map[string]any, params map[string]bundle.Scalar, proto string, requirePin bool) error {
	pin, hasPin, err := paramBytes(params, "pin")
	if err != nil {
		return fmt.Errorf("%s %w", proto, err)
	}
	if requirePin && !hasPin {
		return fmt.Errorf("%s missing required pin", proto)
	}
	if hasPin && len(pin) != sha256.Size {
		return fmt.Errorf("%s pin must be %d bytes, got %d", proto, sha256.Size, len(pin))
	}

	spki, hasSPKI, err := paramBytes(params, "spki")
	if err != nil {
		return fmt.Errorf("%s %w", proto, err)
	}
	if hasSPKI {
		if len(spki) < 1 || len(spki) > 256 {
			return fmt.Errorf("%s spki must be 1..256 bytes, got %d", proto, len(spki))
		}
		sum := sha256.Sum256(spki)
		tlsObj["certificate_public_key_sha256"] = []string{base64.StdEncoding.EncodeToString(sum[:])}
		return nil
	}
	if hasPin {
		// sing-box OutboundTLSOptions supports SPKI pinning (certificate_public_key_sha256),
		// not raw leaf-certificate SHA-256 pinning; never fall back to WebPKI or insecure TLS.
		return fmt.Errorf("%s leaf cert pin without spki is not supported by sing-box outbounds", proto)
	}
	return nil
}

func formatRef(b []byte) string {
	for _, c := range b {
		ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
			c == '.' || c == '_' || c == '-' || c == '/' || c == ':'
		if !ok {
			return hex.EncodeToString(b)
		}
	}
	return string(b)
}

func formatUUID(secret []byte) (string, error) {
	switch len(secret) {
	case 16:
		h := hex.EncodeToString(secret)
		return h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:32], nil
	case 36:
		return string(secret), nil
	default:
		return "", fmt.Errorf("invalid vless secret length %d", len(secret))
	}
}

func formatPassword(secret []byte) string {
	printable := len(secret) > 0
	for _, b := range secret {
		if b < 0x21 || b > 0x7e {
			printable = false
			break
		}
	}
	if printable {
		return string(secret)
	}
	return base64.RawURLEncoding.EncodeToString(secret)
}

func paramText(m map[string]bundle.Scalar, key string) (string, bool, error) {
	sc, ok := m[key]
	if !ok {
		return "", false, nil
	}
	s, ok := sc.Value().(string)
	if !ok {
		return "", true, fmt.Errorf("param %q must be text", key)
	}
	return s, true, nil
}

func paramBytes(m map[string]bundle.Scalar, key string) ([]byte, bool, error) {
	sc, ok := m[key]
	if !ok {
		return nil, false, nil
	}
	b, ok := sc.Value().([]byte)
	if !ok {
		return nil, true, fmt.Errorf("param %q must be bytes", key)
	}
	return b, true, nil
}

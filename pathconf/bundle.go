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
// and Transport.Params key names are not yet frozen in a formal spec table
// (they follow spec/bundle/README.md §4.2 and spec/vectors/bundle/gen_reference.py).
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
		uuidStr, err := formatUUID(nc.Secret)
		if err != nil {
			return nil, "", false, err
		}
		ob := map[string]any{
			"type":        "vless",
			"server":      ipStr,
			"server_port": ep.Port,
			"uuid":        uuidStr,
		}
		security := paramString(params, "security")
		sni := paramString(params, "sni", "server_name")
		flow := paramString(params, "flow")
		network := paramString(params, "network", "transport")
		xPath := paramString(params, "path")
		mode := paramString(params, "mode")
		fp := paramString(params, "fp", "fingerprint")
		pbk := paramBase64URL(params, "pbk", "public_key")
		sid := paramHex(params, "sid", "short_id")

		if security == "reality" || pbk != "" {
			if fp == "" {
				fp = "chrome"
			}
			ob["tls"] = map[string]any{
				"enabled":     true,
				"server_name": sni,
				"utls":        map[string]any{"enabled": true, "fingerprint": fp},
				"reality":     map[string]any{"enabled": true, "public_key": pbk, "short_id": sid},
			}
		} else if security == "tls" || sni != "" {
			tlsObj := map[string]any{"enabled": true}
			if sni != "" {
				tlsObj["server_name"] = sni
			}
			if fp != "" {
				tlsObj["utls"] = map[string]any{"enabled": true, "fingerprint": fp}
			}
			ob["tls"] = tlsObj
		}

		if network == "xhttp" || mode != "" || xPath != "" {
			if mode == "" {
				mode = "packet-up"
			}
			if xPath == "" {
				xPath = "/"
			}
			ob["transport"] = map[string]any{
				"type": "xhttp",
				"path": xPath,
				"mode": mode,
			}
			return ob, "xhttp-" + mode, false, nil
		}
		if flow == "" && security == "reality" {
			// Same default as the node (core/compile DefaultFlow): a
			// Reality endpoint without "flow" is served as Reality-Vision.
			flow = "xtls-rprx-vision"
		}
		if flow != "" {
			ob["flow"] = flow
		}
		if flow == "xtls-rprx-vision" {
			return ob, TrRealityVision, false, nil
		}
		return ob, "vless", false, nil

	case "hysteria2":
		ob := map[string]any{
			"type":        "hysteria2",
			"server":      ipStr,
			"server_port": ep.Port,
			"password":    formatPassword(nc.Secret),
		}
		tlsObj := map[string]any{
			"enabled": true,
			"alpn":    []string{"h3"},
		}
		if sni := paramString(params, "sni", "server_name"); sni != "" {
			tlsObj["server_name"] = sni
		}
		if cert := paramString(params, "certificate", "cert_pem"); cert != "" {
			tlsObj["certificate"] = strings.Split(strings.TrimSpace(cert), "\n")
		} else if spki := paramBytes(params, "spki"); len(spki) > 0 {
			// Nodes serve a self-signed certificate; the projected
			// DER SubjectPublicKeyInfo pins it (as in the subscription).
			pin := sha256.Sum256(spki)
			tlsObj["certificate_public_key_sha256"] = []string{base64.StdEncoding.EncodeToString(pin[:])}
		}
		ob["tls"] = tlsObj
		if obfs := paramString(params, "obfs"); obfs != "" {
			if obfsPwd := paramString(params, "obfs_password"); obfsPwd != "" {
				ob["obfs"] = map[string]any{"type": obfs, "password": obfsPwd}
			}
		}
		return ob, TrHysteria2, true, nil

	case "trojan":
		ob := map[string]any{
			"type":        "trojan",
			"server":      ipStr,
			"server_port": ep.Port,
			"password":    formatPassword(nc.Secret),
		}
		tlsObj := map[string]any{"enabled": true}
		if sni := paramString(params, "sni", "server_name"); sni != "" {
			tlsObj["server_name"] = sni
		}
		ob["tls"] = tlsObj
		return ob, "trojan", false, nil

	default:
		return nil, "", false, fmt.Errorf("unsupported entry protocol %q", ep.Transport.Protocol)
	}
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

func paramString(m map[string]bundle.Scalar, keys ...string) string {
	for _, k := range keys {
		sc, ok := m[k]
		if !ok {
			continue
		}
		if s, ok := sc.Value().(string); ok && s != "" {
			return s
		}
	}
	return ""
}

func paramBytes(m map[string]bundle.Scalar, keys ...string) []byte {
	for _, k := range keys {
		sc, ok := m[k]
		if !ok {
			continue
		}
		if v, ok := sc.Value().([]byte); ok && len(v) > 0 {
			return v
		}
	}
	return nil
}

func paramBase64URL(m map[string]bundle.Scalar, keys ...string) string {
	for _, k := range keys {
		sc, ok := m[k]
		if !ok {
			continue
		}
		switch v := sc.Value().(type) {
		case []byte:
			if len(v) > 0 {
				return base64.RawURLEncoding.EncodeToString(v)
			}
		case string:
			if v != "" {
				return v
			}
		}
	}
	return ""
}

func paramHex(m map[string]bundle.Scalar, keys ...string) string {
	for _, k := range keys {
		sc, ok := m[k]
		if !ok {
			continue
		}
		switch v := sc.Value().(type) {
		case []byte:
			if len(v) > 0 {
				return hex.EncodeToString(v)
			}
		case string:
			if v != "" {
				return v
			}
		}
	}
	return ""
}

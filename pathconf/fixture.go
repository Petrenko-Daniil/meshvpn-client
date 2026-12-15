package pathconf

import (
	"encoding/json"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"

	"meshvpn.local/core/path"
)

// Fixture transports (lab/e2e fixture).
const (
	TrRealityVision = "reality-vision"
	TrXHTTPStream   = "xhttp-stream-up"
	TrXHTTPPacket   = "xhttp-packet-up"
	TrHysteria2     = "hysteria2"
)

// DefaultFixtureTransports are all fixture transports the sing-box-lx base
// dials (XHTTP needs the with_xhttp build tag). Reality-Vision and
// Hysteria2 come first so that the first backup differs in protocol; XHTTP
// rides the same TCP+Reality as Vision and is the later fallback.
var DefaultFixtureTransports = []string{TrRealityVision, TrHysteria2, TrXHTTPStream, TrXHTTPPacket}

// FixtureClient is lab/e2e client.json (written by lab/e2e/deploy.sh).
type FixtureClient struct {
	Name    string `json:"name"`
	Server  string `json:"server"`
	UUID    string `json:"uuid"`
	Reality struct {
		PublicKey  string `json:"public_key"`
		ShortID    string `json:"short_id"`
		ServerName string `json:"server_name"`
	} `json:"reality"`
	Ports struct {
		RealityVision int `json:"reality_vision"`
		XHTTP         int `json:"xhttp"`
		Hysteria2     int `json:"hysteria2"`
		Sink          int `json:"sink"`
	} `json:"ports"`
	XHTTPPath string `json:"xhttp_path"`
	Hysteria2 struct {
		Password    string `json:"password"`
		ServerName  string `json:"server_name"`
		Certificate string `json:"certificate"`
	} `json:"hysteria2"`
}

// LoadFixtureClient reads client.json.
func LoadFixtureClient(name string) (*FixtureClient, error) {
	b, err := os.ReadFile(name) //nolint:gosec // operator-supplied path
	if err != nil {
		return nil, err
	}
	var c FixtureClient
	if err := json.Unmarshal(b, &c); err != nil {
		return nil, fmt.Errorf("pathconf: %s: %w", name, err)
	}
	return &c, nil
}

// FixtureOptions shape the generated paths.
type FixtureOptions struct {
	// Servers are the addresses to dial (default: client.json server). Each
	// address is a separate set of paths (e.g. the IPv4 and IPv6 address).
	Servers []string
	// SNIs are the Reality server names, in preference order (default:
	// client.json reality.server_name). Every name is a separate path: an
	// SNI block on one name leaves the others usable.
	SNIs []string
	// Transports to include (default DefaultFixtureTransports).
	Transports []string
}

// FromFixture builds a path config from a fixture client. Path ids carry
// no addresses or names: <transport>[.sni<i>][.addr<j>].
func FromFixture(c *FixtureClient, o FixtureOptions) (*File, error) {
	servers := o.Servers
	if len(servers) == 0 {
		servers = []string{c.Server}
	}
	snis := o.SNIs
	if len(snis) == 0 {
		snis = []string{c.Reality.ServerName}
	}
	trs := o.Transports
	if len(trs) == 0 {
		trs = DefaultFixtureTransports
	}
	node := c.Name
	if node == "" {
		node = "server"
	}
	f := &File{
		Version: Version,
		Probe: Probe{
			Target:    net.JoinHostPort("127.0.0.1", strconv.Itoa(c.Ports.Sink)),
			LightPath: "/ping",
			DeepPath:  "/bytes/%d",
		},
	}
	for j, srv := range servers {
		suffix := ""
		if len(servers) > 1 {
			suffix = fmt.Sprintf(".addr%d", j)
		}
		// Prior: a second SNI on the same address weighs more than the next
		// transport, so the first backup differs in protocol (a TCP freeze or
		// an IP-level fault hits every SNI alike), then address order.
		for ti, tr := range trs {
			prior := 100 + 50*ti + 20*j
			switch tr {
			case TrRealityVision, TrXHTTPStream, TrXHTTPPacket:
				for si, sni := range snis {
					ob, err := json.Marshal(realityOutbound(c, tr, srv, sni))
					if err != nil {
						return nil, err
					}
					id := tr
					if len(snis) > 1 {
						id += fmt.Sprintf(".sni%d", si)
					}
					f.Paths = append(f.Paths, Entry{
						ID: path.PathID(id + suffix), Entry: node, Transport: tr,
						PriorMS: prior + 75*si, Outbound: ob,
					})
				}
			case TrHysteria2:
				ob, err := json.Marshal(hy2Outbound(c, srv))
				if err != nil {
					return nil, err
				}
				f.Paths = append(f.Paths, Entry{
					ID: path.PathID(tr + suffix), Entry: node, Transport: tr,
					PriorMS: prior, UDP: true, Outbound: ob,
				})
			default:
				return nil, fmt.Errorf("pathconf: unknown fixture transport %q", tr)
			}
		}
	}
	return f, f.Validate()
}

func realityOutbound(c *FixtureClient, tr, server, sni string) map[string]any {
	ob := map[string]any{
		"type": "vless", "server": server, "uuid": c.UUID,
		"tls": map[string]any{
			"enabled": true, "server_name": sni,
			"utls":    map[string]any{"enabled": true, "fingerprint": "chrome"},
			"reality": map[string]any{"enabled": true, "public_key": c.Reality.PublicKey, "short_id": c.Reality.ShortID},
		},
	}
	if tr == TrRealityVision {
		ob["server_port"] = c.Ports.RealityVision
		ob["flow"] = "xtls-rprx-vision"
		return ob
	}
	ob["server_port"] = c.Ports.XHTTP
	ob["transport"] = map[string]any{
		"type": "xhttp", "path": c.XHTTPPath, "mode": strings.TrimPrefix(tr, "xhttp-"),
		"x_padding_bytes": "100-1000",
	}
	return ob
}

func hy2Outbound(c *FixtureClient, server string) map[string]any {
	return map[string]any{
		"type": "hysteria2", "server": server, "server_port": c.Ports.Hysteria2,
		"password": c.Hysteria2.Password,
		"tls": map[string]any{
			"enabled": true, "server_name": c.Hysteria2.ServerName, "alpn": []string{"h3"},
			"certificate": strings.Split(strings.TrimSpace(c.Hysteria2.Certificate), "\n"),
		},
	}
}

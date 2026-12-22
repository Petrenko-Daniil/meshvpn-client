package enroll

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"time"
)

// ChannelTunnel names the fallback channel through the running engine.
const ChannelTunnel = "tunnel"

const (
	tunnelInfoFile          = "tunnel.json"
	tunnelInfoVersion       = 1
	maxConnectResponseBytes = 64 << 10
)

// TunnelInfo advertises the running engine's control proxy (issue #19): a
// loopback HTTP CONNECT proxy whose connections always take the engine's
// mesh outbound (path selection, never the geo-split direct outbound or
// the OS route), so it works with and without TUN and authority traffic
// sent into it cannot loop back to the bypass. `meshvpn up` and `meshvpn
// run` write it to the state directory while the engine runs; `meshvpn
// bundle update` reads it to build its tunnel fallback channel. The
// credentials keep other local users (who cannot read the 0700 state
// directory) off the proxy.
type TunnelInfo struct {
	Version  int    `json:"version"`
	Proxy    string `json:"proxy"` // loopback host:port
	Username string `json:"username"`
	Password string `json:"password"`
	PID      int    `json:"pid"`
}

// NewTunnelInfo returns a TunnelInfo with fresh random credentials; the
// caller sets Proxy once the engine listens.
func NewTunnelInfo() (*TunnelInfo, error) {
	var b [24]byte
	if _, err := rand.Read(b[:]); err != nil {
		return nil, err
	}
	return &TunnelInfo{
		Version:  tunnelInfoVersion,
		Username: "meshvpn-" + hex.EncodeToString(b[:4]),
		Password: hex.EncodeToString(b[4:]),
		PID:      os.Getpid(),
	}, nil
}

func (ti *TunnelInfo) validate() error {
	if ti.Version != tunnelInfoVersion {
		return fmt.Errorf("enroll: tunnel info version %d unsupported", ti.Version)
	}
	ap, err := netip.ParseAddrPort(ti.Proxy)
	if err != nil {
		return fmt.Errorf("enroll: tunnel proxy %q: %w", ti.Proxy, err)
	}
	if !ap.Addr().IsLoopback() || ap.Port() == 0 {
		return fmt.Errorf("enroll: tunnel proxy %q is not a loopback address", ti.Proxy)
	}
	if ti.Username == "" || ti.Password == "" {
		return errors.New("enroll: tunnel proxy credentials missing")
	}
	return nil
}

// WriteTunnelInfo stores ti in dir (0600).
func WriteTunnelInfo(dir string, ti *TunnelInfo) error {
	if err := ti.validate(); err != nil {
		return err
	}
	raw, err := json.Marshal(ti) //nolint:gosec // G117: local proxy credentials, stored 0600 in the 0700 state dir
	if err != nil {
		return err
	}
	return writeFileAtomic(filepath.Join(dir, tunnelInfoFile), raw, filePerm)
}

// LoadTunnelInfo reads the TunnelInfo of a running engine from dir. The
// error wraps os.ErrNotExist when no engine advertises one. A stale file
// (engine killed) loads fine; dialing it then fails fast.
func LoadTunnelInfo(dir string) (*TunnelInfo, error) {
	raw, err := readFileBounded(filepath.Join(dir, tunnelInfoFile), maxTunnelFileBytes) // fixed name in the state dir
	if err != nil {
		return nil, err
	}
	var ti TunnelInfo
	if err := json.Unmarshal(raw, &ti); err != nil {
		return nil, fmt.Errorf("enroll: tunnel info: %w", err)
	}
	if err := ti.validate(); err != nil {
		return nil, err
	}
	return &ti, nil
}

// RemoveTunnelInfo deletes the TunnelInfo from dir if it is ours (pid
// matches), so a second instance's file is left alone.
func RemoveTunnelInfo(dir string, ti *TunnelInfo) error {
	cur, err := LoadTunnelInfo(dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return os.Remove(filepath.Join(dir, tunnelInfoFile))
	}
	if ti != nil && (cur.PID != ti.PID || cur.Proxy != ti.Proxy) {
		return nil
	}
	return os.Remove(filepath.Join(dir, tunnelInfoFile))
}

// Channel returns the tunnel fallback channel through this proxy.
func (ti *TunnelInfo) Channel() Channel {
	return Channel{
		Name: ChannelTunnel,
		Dial: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return DialHTTPConnect(ctx, nil, ti.Proxy, ti.Username, ti.Password, network, addr)
		},
	}
}

// DialHTTPConnect opens a TCP tunnel to addr through the HTTP proxy at
// proxy (RFC 9110 CONNECT) with Basic credentials. The proxy itself is
// dialed with base (nil: a plain net.Dialer).
func DialHTTPConnect(ctx context.Context, base func(ctx context.Context, network, addr string) (net.Conn, error), proxy, user, pass, network, addr string) (net.Conn, error) {
	switch network {
	case "tcp", "tcp4", "tcp6":
	default:
		return nil, fmt.Errorf("enroll: tunnel: network %q unsupported", network)
	}
	if base == nil {
		var d net.Dialer
		base = d.DialContext
	}
	conn, err := base(ctx, "tcp", proxy)
	if err != nil {
		return nil, fmt.Errorf("tunnel proxy %s: %w", proxy, err)
	}
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	} else {
		_ = conn.SetDeadline(time.Now().Add(30 * time.Second))
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Unix(1, 0)) })
	defer stop()

	req := "CONNECT " + addr + " HTTP/1.1\r\nHost: " + addr + "\r\n"
	var basicAuth string
	if user != "" || pass != "" {
		basicAuth = base64.StdEncoding.EncodeToString([]byte(user + ":" + pass))
		req += "Proxy-Authorization: Basic " + basicAuth + "\r\n"
	}
	req += "\r\n"
	if _, err := conn.Write([]byte(req)); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("tunnel proxy %s: %w", proxy, err)
	}
	capR := &cappedReader{r: conn, remaining: maxConnectResponseBytes}
	br := bufio.NewReader(capR)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("tunnel proxy %s: %w", proxy, err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		_ = conn.Close()
		status := sanitizeServerText(resp.Status, basicAuth)
		if pass != "" {
			status = sanitizeServerText(status, pass)
		}
		return nil, fmt.Errorf("tunnel proxy %s: CONNECT %s: %s", proxy, addr, status)
	}
	capR.disabled = true
	if !stop() {
		_ = conn.Close()
		return nil, ctx.Err()
	}
	_ = conn.SetDeadline(time.Time{})
	if br.Buffered() > 0 {
		return &bufferedConn{Conn: conn, r: br}, nil
	}
	return conn, nil
}

// cappedReader bounds the number of bytes read while parsing an HTTP CONNECT
// response header, then passes reads through unrestricted once disabled.
type cappedReader struct {
	r         io.Reader
	remaining int
	disabled  bool
}

func (c *cappedReader) Read(p []byte) (int, error) {
	if c.disabled {
		return c.r.Read(p)
	}
	if c.remaining <= 0 {
		return 0, fmt.Errorf("CONNECT response exceeds %d-byte limit", maxConnectResponseBytes)
	}
	if len(p) > c.remaining {
		p = p[:c.remaining]
	}
	n, err := c.r.Read(p)
	c.remaining -= n
	return n, err
}

// bufferedConn returns bytes the CONNECT response reader read ahead.
type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (c *bufferedConn) Read(b []byte) (int, error) { return c.r.Read(b) }

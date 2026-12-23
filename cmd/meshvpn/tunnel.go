package main

import (
	"errors"
	"log/slog"
	"os"

	"meshvpn.local/client/engine"
	"meshvpn.local/client/enroll"
)

// authorityTunnel is the control proxy a running `up` / `run` offers to
// `meshvpn bundle update` (issue #19): when no authority is reachable
// directly, an enrolled device fetches its bundle through its own tunnel.
type authorityTunnel struct {
	dir  string
	info *enroll.TunnelInfo
}

// newAuthorityTunnel prepares the control proxy credentials; nil (no
// proxy) if they cannot be generated.
func newAuthorityTunnel(stateDir string, log *slog.Logger) *authorityTunnel {
	ti, err := enroll.NewTunnelInfo()
	if err != nil {
		log.Warn("authority tunnel disabled", "err", err.Error())
		return nil
	}
	return &authorityTunnel{dir: stateDir, info: ti}
}

// engineConfig is the engine's Control option (nil when disabled).
func (t *authorityTunnel) engineConfig() *engine.ControlConfig {
	if t == nil {
		return nil
	}
	return &engine.ControlConfig{Listen: "127.0.0.1:0", Username: t.info.Username, Password: t.info.Password}
}

// publish advertises the running engine's control proxy in the state
// directory. Failure only disables the tunnel fallback.
func (t *authorityTunnel) publish(eng interface{ ControlAddr() string }, log *slog.Logger) {
	if t == nil || eng.ControlAddr() == "" {
		return
	}
	t.info.Proxy = eng.ControlAddr()
	if err := enroll.WriteTunnelInfo(t.dir, t.info); err != nil {
		log.Warn("authority tunnel not advertised", "err", err.Error())
		return
	}
	log.Info("authority tunnel advertised", "proxy", t.info.Proxy)
}

// withdraw removes the advertisement (before the engine stops).
func (t *authorityTunnel) withdraw(log *slog.Logger) {
	if t == nil || t.info.Proxy == "" {
		return
	}
	if err := enroll.RemoveTunnelInfo(t.dir, t.info); err != nil {
		log.Warn("authority tunnel advertisement not removed", "err", err.Error())
	}
}

// channel is the in-process tunnel channel of the background updater
// (nil when the engine has no control proxy).
func (t *authorityTunnel) channel() *enroll.Channel {
	if t == nil || t.info.Proxy == "" {
		return nil
	}
	ch := t.info.Channel()
	return &ch
}

// tunnelFallback returns the fallback channels of `bundle update`: the
// tunnel of a running engine, if one is advertised in stateDir.
func tunnelFallback(stateDir string, log *slog.Logger) []enroll.Channel {
	ti, err := enroll.LoadTunnelInfo(stateDir)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			log.Warn("ignoring authority tunnel advertisement", "err", err.Error())
		}
		return nil
	}
	return []enroll.Channel{ti.Channel()}
}

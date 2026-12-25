package session

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"testing"

	"meshvpn.local/client/platform/windows/netcfg"
	"meshvpn.local/client/platform/windows/wfp"
)

var (
	epOld = wfp.Endpoint{Addr: netip.MustParseAddr("192.0.2.10"), Port: 443, Proto: "tcp"}
	epNew = wfp.Endpoint{Addr: netip.MustParseAddr("203.0.113.5"), Port: 443, Proto: "tcp"}
)

func hasHostRoute(routes []netcfg.Route, addr string) bool {
	want := netip.MustParsePrefix(addr + "/32")
	return slices.ContainsFunc(routes, func(r netcfg.Route) bool { return r.Prefix == want })
}

func TestAllowEndpointsBeforeAttachUpdatesKillSwitchOnly(t *testing.T) {
	w := &world{}
	s := newSession(t, w)
	ctx := context.Background()
	if err := s.Lock(ctx); err != nil {
		t.Fatal(err)
	}
	eps := []wfp.Endpoint{epNew}
	if err := s.AllowEndpoints(ctx, eps); err != nil {
		t.Fatal(err)
	}
	if w.installed == nil || !slices.Equal(w.installed.Endpoints, eps) {
		t.Fatalf("kill switch endpoints = %v, want %v", w.installed, eps)
	}
	if !slices.Equal(s.Config.Endpoints, eps) {
		t.Fatalf("config endpoints = %v, want %v", s.Config.Endpoints, eps)
	}
	if len(s.routes) != 0 {
		t.Fatalf("no routes before Attach, got %v", s.routes)
	}
}

func TestAllowEndpointsWhileAttachedWidensThenNarrows(t *testing.T) {
	w := &world{}
	s := newSession(t, w)
	ctx := context.Background()
	if err := s.Lock(ctx); err != nil {
		t.Fatal(err)
	}
	if err := s.Attach(ctx); err != nil {
		t.Fatal(err)
	}
	oldHost := netip.MustParseAddr("192.0.2.10")
	if !hasHostRoute(s.routes, oldHost.String()) {
		t.Fatalf("attach must route the old entry, routes %v", s.routes)
	}

	// Widen step: the new entry is admitted alongside the old one.
	union := []wfp.Endpoint{epOld, epNew}
	if err := s.AllowEndpoints(ctx, union); err != nil {
		t.Fatal(err)
	}
	if !hasHostRoute(s.routes, "203.0.113.5") {
		t.Fatalf("host route for the added entry missing: %v", s.routes)
	}

	// Narrow step: the old entry is dropped, its host route goes with it.
	if err := s.AllowEndpoints(ctx, []wfp.Endpoint{epNew}); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(w.installed.Endpoints, []wfp.Endpoint{epNew}) {
		t.Fatalf("kill switch endpoints after narrow = %v", w.installed.Endpoints)
	}
	if hasHostRoute(s.routes, oldHost.String()) {
		t.Fatalf("removed entry still routed: %v", s.routes)
	}
	st, err := loadState(s.Config.StateFile)
	if err != nil {
		t.Fatal(err)
	}
	if hasHostRoute(st.Routes, oldHost.String()) || !hasHostRoute(st.Routes, "203.0.113.5") {
		t.Fatalf("persisted state out of step with routes: %v", st.Routes)
	}
	if w.installed.TUNLUID == 0 {
		t.Fatal("kill switch lost the TUN LUID after AllowEndpoints")
	}
}

func TestAllowEndpointsFailureKeepsOldEndpoints(t *testing.T) {
	w := &world{}
	s := newSession(t, w)
	ctx := context.Background()
	if err := s.Lock(ctx); err != nil {
		t.Fatal(err)
	}
	if err := s.Attach(ctx); err != nil {
		t.Fatal(err)
	}
	before := slices.Clone(s.Config.Endpoints)
	installedBefore := w.installed.Endpoints
	s.Interfaces = func() ([]netcfg.Interface, error) { return nil, errors.New("no adapters") }
	if err := s.AllowEndpoints(ctx, []wfp.Endpoint{epNew}); err == nil {
		t.Fatal("expected error when interfaces cannot be read")
	}
	if !slices.Equal(s.Config.Endpoints, before) || !slices.Equal(w.installed.Endpoints, installedBefore) {
		t.Fatalf("endpoints changed on failure: config %v, kill switch %v", s.Config.Endpoints, w.installed.Endpoints)
	}
}

func TestAllowEndpointsRejectsIPv6(t *testing.T) {
	w := &world{}
	s := newSession(t, w)
	ctx := context.Background()
	if err := s.Lock(ctx); err != nil {
		t.Fatal(err)
	}
	bad := wfp.Endpoint{Addr: netip.MustParseAddr("2001:db8::1"), Port: 443, Proto: "tcp"}
	if err := s.AllowEndpoints(ctx, []wfp.Endpoint{bad}); err == nil {
		t.Fatal("IPv6 entry accepted")
	}
	if slices.Contains(s.Config.Endpoints, bad) {
		t.Fatal("IPv6 entry stored in config")
	}
}

// A bundle update that loses the race with a stop must not put the
// persistent filters or routes back after Unlock: the host would stay
// offline after a clean stop.
func TestNoChangesAfterDetachOrUnlock(t *testing.T) {
	ctx := context.Background()
	for _, end := range []string{"detach", "unlock"} {
		w := &world{}
		s := newSession(t, w)
		if err := s.Lock(ctx); err != nil {
			t.Fatal(err)
		}
		if err := s.Attach(ctx); err != nil {
			t.Fatal(err)
		}
		if err := s.Detach(ctx); err != nil {
			t.Fatal(err)
		}
		if end == "unlock" {
			if err := s.Unlock(ctx); err != nil {
				t.Fatal(err)
			}
		}
		before := w.installed
		if err := s.AllowEndpoints(ctx, []wfp.Endpoint{epNew}); err != nil {
			t.Fatalf("%s: AllowEndpoints: %v", end, err)
		}
		if err := s.Recover(ctx); err != nil {
			t.Fatalf("%s: Recover: %v", end, err)
		}
		if w.installed != before || (end == "unlock" && w.installed != nil) {
			t.Fatalf("%s: kill switch re-applied: %v", end, w.installed)
		}
		if len(s.routes) != 0 {
			t.Fatalf("%s: routes re-added: %v", end, s.routes)
		}
		// A new session on the same value works again, and before Attach
		// AllowEndpoints must not open the TUN or add routes.
		if err := s.Lock(ctx); err != nil {
			t.Fatal(err)
		}
		if err := s.AllowEndpoints(ctx, []wfp.Endpoint{epNew}); err != nil {
			t.Fatal(err)
		}
		if w.installed == nil || !slices.Equal(w.installed.Endpoints, []wfp.Endpoint{epNew}) {
			t.Fatalf("%s: AllowEndpoints ignored after a new Lock: %v", end, w.installed)
		}
		if w.installed.TUNLUID != 0 {
			t.Fatalf("%s: AllowEndpoints before Attach opened TUN LUID %#x", end, w.installed.TUNLUID)
		}
		if len(s.routes) != 0 {
			t.Fatalf("%s: AllowEndpoints before Attach added routes: %v", end, s.routes)
		}
	}
}

func TestAllowEndpointsRevokeWithoutGateway(t *testing.T) {
	w := &world{}
	s := newSession(t, w)
	ctx := context.Background()
	if err := s.Lock(ctx); err != nil {
		t.Fatal(err)
	}
	if err := s.Attach(ctx); err != nil {
		t.Fatal(err)
	}
	// Physical gateway disappears while a revocation bundle (no endpoints) arrives.
	s.Interfaces = func() ([]netcfg.Interface, error) {
		return []netcfg.Interface{
			{Name: "Wi-Fi", Index: 7, LUID: 0x47000000000001, Up: false},
			{Name: "mvtun0", Index: 23, LUID: 0x83000000000003, Up: true},
		}, nil
	}
	if err := s.AllowEndpoints(ctx, nil); err != nil {
		t.Fatalf("revoking all endpoints without gateway failed: %v", err)
	}
	if w.installed == nil || len(w.installed.Endpoints) != 0 {
		t.Fatalf("endpoints still permitted after revoke: %+v", w.installed)
	}
	if hasHostRoute(s.routes, "192.0.2.10") || hasHostRoute(s.routes, "198.51.100.20") {
		t.Fatalf("host routes left after revoke: %v", s.routes)
	}
}

func TestAllowEndpointsInvalidDoesNotPolluteStateAndClonesInput(t *testing.T) {
	w := &world{}
	s := newSession(t, w)
	ctx := context.Background()
	if err := s.Lock(ctx); err != nil {
		t.Fatal(err)
	}
	if err := s.Attach(ctx); err != nil {
		t.Fatal(err)
	}
	bad := wfp.Endpoint{Addr: netip.MustParseAddr("203.0.113.99"), Port: 0, Proto: "tcp"}
	if err := s.AllowEndpoints(ctx, []wfp.Endpoint{bad}); err == nil {
		t.Fatal("invalid endpoint port 0 accepted")
	}
	st, err := loadState(s.Config.StateFile)
	if err != nil {
		t.Fatal(err)
	}
	if hasHostRoute(st.Routes, "203.0.113.99") {
		t.Fatalf("invalid endpoint polluted state file: %+v", st.Routes)
	}

	input := []wfp.Endpoint{epNew}
	if err := s.AllowEndpoints(ctx, input); err != nil {
		t.Fatalf("AllowEndpoints: %v", err)
	}
	input[0] = epOld
	if !slices.Equal(s.Config.Endpoints, []wfp.Endpoint{epNew}) {
		t.Fatalf("mutating caller slice mutated Config.Endpoints: %v", s.Config.Endpoints)
	}
}

func TestAllowEndpointsCleansStaleGatewayRoutes(t *testing.T) {
	w := &world{}
	s := newSession(t, w)
	ctx := context.Background()
	if err := s.Lock(ctx); err != nil {
		t.Fatal(err)
	}
	if err := s.Attach(ctx); err != nil {
		t.Fatal(err)
	}
	// Gateway changes before AllowEndpoints narrows to epOld.
	s.Interfaces = func() ([]netcfg.Interface, error) {
		return []netcfg.Interface{
			{Name: "Wi-Fi-2", Index: 12, LUID: 0x91000000000004, Up: true, Gateway: netip.MustParseAddr("10.20.0.1"), Metric: 25},
			{Name: "mvtun0", Index: 23, LUID: 0x83000000000003, Up: true},
		}, nil
	}
	if err := s.AllowEndpoints(ctx, []wfp.Endpoint{epOld}); err != nil {
		t.Fatalf("AllowEndpoints across gateway switch: %v", err)
	}
	for _, r := range s.routes {
		if r.Prefix.Bits() == 32 && r.NextHop == netip.MustParseAddr("192.168.1.1") {
			t.Fatalf("stale gateway host route remained: %v", s.routes)
		}
	}
}

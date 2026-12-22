//go:build windows

package wfp

import (
	"net/netip"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Compile-time checks for Firewall methods (never invoked in tests).
var (
	_ func(Firewall, Config) error = Firewall.Apply
	_ func(Firewall) error         = Firewall.Remove
	_ func(Firewall) (bool, error) = Firewall.Installed
)

func TestProviderAndSublayerKeys(t *testing.T) {
	var zero windows.GUID
	if ProviderKey == zero {
		t.Fatal("ProviderKey is zero")
	}
	if SublayerKey == zero {
		t.Fatal("SublayerKey is zero")
	}
	if ProviderKey == SublayerKey {
		t.Fatal("ProviderKey and SublayerKey must be distinct")
	}
}

func TestPersistentObjectSpecs(t *testing.T) {
	var name, desc uint16
	sess := newSession(&name)
	if sess.flags != 0 {
		t.Fatalf("session flags = %#x, want 0 (non-dynamic so objects persist)", sess.flags)
	}
	if sess.displayData.name != &name {
		t.Fatal("session display name pointer mismatch")
	}

	prov := newProvider(&name, &desc)
	if prov.flags&fwpmProviderFlagPersistent == 0 {
		t.Fatalf("provider flags = %#x, missing fwpmProviderFlagPersistent", prov.flags)
	}
	if prov.providerKey != ProviderKey {
		t.Fatal("provider key mismatch")
	}

	sub := newSublayer(&name, &desc)
	if sub.flags&fwpmSublayerFlagPersistent == 0 {
		t.Fatalf("sublayer flags = %#x, missing fwpmSublayerFlagPersistent", sub.flags)
	}
	if sub.subLayerKey != SublayerKey {
		t.Fatal("sublayer key mismatch")
	}
	if sub.providerKey == nil || *sub.providerKey != ProviderKey {
		t.Fatal("sublayer provider key mismatch")
	}
	if sub.weight != 0xffff {
		t.Fatalf("sublayer weight = %#x, want 0xffff", sub.weight)
	}

	for _, tc := range []struct {
		name   string
		filter Filter
		action uint32
		conds  []fwpmFilterCondition0
	}{
		{
			name:   "block without conditions",
			filter: Filter{Name: "block all", Layer: ConnectV4, Action: Block, Weight: WeightBlockAll},
			action: fwpActionBlock,
		},
		{
			name:   "monitor at max uint8 weight",
			filter: Filter{Name: "monitor", Layer: ConnectV4, Action: Permit, Weight: WeightMonitor},
			action: fwpActionPermit,
		},
		{
			name:   "permit with condition",
			filter: Filter{Name: "loopback", Layer: RecvAcceptV6, Action: Permit, Weight: WeightLoopback},
			action: fwpActionPermit,
			conds:  []fwpmFilterCondition0{{fieldKey: condFlags, matchType: fwpMatchFlagsAllSet}},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			wf, err := newFilter(&name, tc.filter, tc.conds)
			if err != nil {
				t.Fatalf("newFilter: %v", err)
			}
			if wf.flags&fwpmFilterFlagPersistent == 0 {
				t.Fatalf("filter flags = %#x, missing fwpmFilterFlagPersistent", wf.flags)
			}
			if wf.providerKey == nil || *wf.providerKey != ProviderKey {
				t.Fatal("filter provider key mismatch")
			}
			if wf.subLayerKey != SublayerKey {
				t.Fatal("filter sublayer key mismatch")
			}
			if wf.layerKey != *layerKeys[tc.filter.Layer] {
				t.Fatal("filter layer key mismatch")
			}
			if wf.weight.typ != fwpUint8 || wf.weight.value != uintptr(tc.filter.Weight) || wf.weight.value > MaxFilterWeight {
				t.Fatalf("filter weight = %+v, want uint8(%d) <= %d", wf.weight, tc.filter.Weight, MaxFilterWeight)
			}
			if wf.action.typ != tc.action || wf.action.typ&fwpActionFlagTerminating == 0 {
				t.Fatalf("filter action = %#x, want terminating %#x", wf.action.typ, tc.action)
			}
			if int(wf.numFilterConditions) != len(tc.conds) {
				t.Fatalf("numFilterConditions = %d, want %d", wf.numFilterConditions, len(tc.conds))
			}
			if len(tc.conds) == 0 && wf.filterCondition != nil {
				t.Fatal("expected nil filterCondition slice pointer")
			}
			if len(tc.conds) > 0 && wf.filterCondition != &tc.conds[0] {
				t.Fatal("filterCondition pointer mismatch")
			}
		})
	}
}

func TestNewFilterRejectsInvalid(t *testing.T) {
	var name uint16
	if _, err := newFilter(&name, Filter{Name: "too heavy", Layer: ConnectV4, Action: Permit, Weight: MaxFilterWeight + 1}, nil); err == nil {
		t.Fatal("expected error for FWP_UINT8 weight > 15")
	}
	if _, err := newFilter(&name, Filter{Name: "bad layer", Layer: Layer(99), Action: Block, Weight: 0}, nil); err == nil {
		t.Fatal("expected error for unknown layer")
	}
	if _, err := newFilter(&name, Filter{Name: "bad action", Layer: ConnectV4, Action: Action(99), Weight: 0}, nil); err == nil {
		t.Fatal("expected error for unknown action")
	}
}

func TestBuildFullPlanStructs(t *testing.T) {
	var name uint16
	var appBlob, monBlob fwpByteBlob
	cfg := Config{
		App:        app,
		MonitorApp: monitorApp,
		TUNLUID:    0x6000000001234,
		IPv6Tunnel: true,
		Endpoints: []Endpoint{
			{Addr: netip.MustParseAddr("192.0.2.10"), Port: 443, Proto: "tcp"},
			{Addr: netip.MustParseAddr("2001:db8::1"), Port: 8443, Proto: "udp"},
		},
		LAN: []netip.Prefix{
			netip.MustParsePrefix("192.168.1.0/24"),
			netip.MustParsePrefix("fe80::/10"),
		},
	}
	apps := map[string]*fwpByteBlob{
		app:        &appBlob,
		monitorApp: &monBlob,
	}
	plan, err := Plan(cfg)
	if err != nil {
		t.Fatalf("Plan: %v", err)
	}
	for _, f := range plan {
		conds, _, err := buildConditions(f, apps)
		if err != nil {
			t.Fatalf("buildConditions(%s): %v", f, err)
		}
		wf, err := newFilter(&name, f, conds)
		if err != nil {
			t.Fatalf("newFilter(%s): %v", f, err)
		}
		if wf.weight.typ != fwpUint8 || wf.weight.value > MaxFilterWeight {
			t.Fatalf("filter %s invalid weight: %+v", f, wf.weight)
		}
		if wf.flags&fwpmFilterFlagPersistent == 0 {
			t.Fatalf("filter %s missing persistent flag", f)
		}
	}
}

func TestBuildConditions(t *testing.T) {
	var appBlob fwpByteBlob
	apps := map[string]*fwpByteBlob{app: &appBlob}
	v4Single := netip.MustParsePrefix("192.0.2.10/32")
	v4Net := netip.MustParsePrefix("192.168.1.0/24")
	v4All := netip.MustParsePrefix("0.0.0.0/0")
	v6Single := netip.MustParsePrefix("2001:db8::1/128")
	v6Net := netip.MustParsePrefix("fe80::/10")

	conds, keep, err := buildConditions(Filter{
		Conditions: []Condition{
			{Field: FieldLoopback},
			{Field: FieldLocalInterface, Num: 0x6000000001234},
			{Field: FieldAppID, App: app},
			{Field: FieldRemoteAddr, Prefix: v4Single},
			{Field: FieldRemoteAddr, Prefix: v4Net},
			{Field: FieldRemoteAddr, Prefix: v4All},
			{Field: FieldRemoteAddr, Prefix: v6Single},
			{Field: FieldRemoteAddr, Prefix: v6Net},
			{Field: FieldRemotePort, Num: 443},
			{Field: FieldLocalPort, Num: 68},
			{Field: FieldICMPType, Num: 135},
			{Field: FieldProtocol, Num: ProtoUDP},
		},
	}, apps)
	if err != nil {
		t.Fatalf("buildConditions: %v", err)
	}
	if len(conds) != 12 {
		t.Fatalf("len(conds) = %d, want 12", len(conds))
	}
	if len(keep) != 5 {
		t.Fatalf("len(keep) = %d, want 5", len(keep))
	}

	if conds[0].fieldKey != condFlags || conds[0].matchType != fwpMatchFlagsAllSet ||
		conds[0].value.typ != fwpUint32 || conds[0].value.value != fwpConditionFlagIsLoopback {
		t.Errorf("loopback = %+v", conds[0])
	}
	if ifacePtr, ok := keep[0].(*uint64); !ok || conds[1].fieldKey != condLocalInterface ||
		conds[1].matchType != fwpMatchEqual || conds[1].value.typ != fwpUint64 ||
		conds[1].value.value != uintptr(unsafe.Pointer(ifacePtr)) || *ifacePtr != 0x6000000001234 { //nolint:gosec // test verifies pointer stored in C struct
		t.Errorf("iface = %+v, keep[0]=%#v", conds[1], keep[0])
	}
	if conds[2].fieldKey != condAppID || conds[2].matchType != fwpMatchEqual ||
		conds[2].value.typ != fwpByteBlobType || conds[2].value.value != uintptr(unsafe.Pointer(&appBlob)) { //nolint:gosec // test verifies pointer stored in C struct
		t.Errorf("app = %+v", conds[2])
	}
	if conds[3].fieldKey != condRemoteAddress || conds[3].value.typ != fwpUint32 || conds[3].value.value != 0xc000020a {
		t.Errorf("v4 single = %+v, want uint32(0xc000020a)", conds[3])
	}
	if m, ok := keep[1].(*fwpV4AddrAndMask); !ok || conds[4].fieldKey != condRemoteAddress ||
		conds[4].value.typ != fwpV4AddrMaskType || conds[4].value.value != uintptr(unsafe.Pointer(m)) || //nolint:gosec // test verifies pointer stored in C struct
		m.addr != 0xc0a80100 || m.mask != 0xffffff00 {
		t.Errorf("v4 net = %+v, keep[1]=%#v", conds[4], keep[1])
	}
	if m, ok := keep[2].(*fwpV4AddrAndMask); !ok || conds[5].fieldKey != condRemoteAddress ||
		conds[5].value.typ != fwpV4AddrMaskType || conds[5].value.value != uintptr(unsafe.Pointer(m)) || //nolint:gosec // test verifies pointer stored in C struct
		m.addr != 0 || m.mask != 0 {
		t.Errorf("v4 /0 = %+v, keep[2]=%#v", conds[5], keep[2])
	}
	if b, ok := keep[3].(*[16]byte); !ok || conds[6].fieldKey != condRemoteAddress ||
		conds[6].value.typ != fwpByteArray16 || conds[6].value.value != uintptr(unsafe.Pointer(b)) || //nolint:gosec // test verifies pointer stored in C struct
		*b != v6Single.Addr().As16() {
		t.Errorf("v6 single = %+v, keep[3]=%#v", conds[6], keep[3])
	}
	if m, ok := keep[4].(*fwpV6AddrAndMask); !ok || conds[7].fieldKey != condRemoteAddress ||
		conds[7].value.typ != fwpV6AddrMaskType || conds[7].value.value != uintptr(unsafe.Pointer(m)) || //nolint:gosec // test verifies pointer stored in C struct
		m.addr != v6Net.Addr().As16() || m.prefixLength != 10 {
		t.Errorf("v6 net = %+v, keep[4]=%#v", conds[7], keep[4])
	}
	if conds[8].fieldKey != condRemotePort || conds[8].value.typ != fwpUint16 || conds[8].value.value != 443 {
		t.Errorf("rport = %+v", conds[8])
	}
	if conds[9].fieldKey != condLocalPort || conds[9].value.typ != fwpUint16 || conds[9].value.value != 68 {
		t.Errorf("lport = %+v", conds[9])
	}
	if conds[10].fieldKey != condLocalPort || conds[10].value.typ != fwpUint16 || conds[10].value.value != 135 {
		t.Errorf("icmp_type = %+v", conds[10])
	}
	if conds[11].fieldKey != condProtocol || conds[11].value.typ != fwpUint8 || conds[11].value.value != ProtoUDP {
		t.Errorf("proto = %+v", conds[11])
	}
}

func TestBuildConditionsRejectsInvalid(t *testing.T) {
	for _, tc := range []struct {
		name string
		cond Condition
	}{
		{name: "missing app id", cond: Condition{Field: FieldAppID, App: monitorApp}},
		{name: "invalid remote prefix", cond: Condition{Field: FieldRemoteAddr}},
		{name: "remote port overflow", cond: Condition{Field: FieldRemotePort, Num: 70000}},
		{name: "local port overflow", cond: Condition{Field: FieldLocalPort, Num: 70000}},
		{name: "protocol overflow", cond: Condition{Field: FieldProtocol, Num: 256}},
		{name: "unknown field", cond: Condition{Field: Field(99)}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, _, err := buildConditions(Filter{Conditions: []Condition{tc.cond}}, nil); err == nil {
				t.Fatalf("expected error for %s", tc.name)
			}
		})
	}
}

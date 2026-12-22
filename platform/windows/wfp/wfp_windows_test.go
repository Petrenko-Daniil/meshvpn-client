//go:build windows

package wfp

import (
	"testing"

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
			name:   "permit with condition",
			filter: Filter{Name: "loopback", Layer: RecvAcceptV6, Action: Permit, Weight: WeightLoopback},
			action: fwpActionPermit,
			conds:  []fwpmFilterCondition0{{fieldKey: condFlags, matchType: fwpMatchFlagsAllSet}},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			wf := newFilter(&name, tc.filter, tc.conds)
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
			if wf.weight.typ != fwpUint8 || wf.weight.value != uintptr(tc.filter.Weight) {
				t.Fatalf("filter weight = %+v, want uint8(%d)", wf.weight, tc.filter.Weight)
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

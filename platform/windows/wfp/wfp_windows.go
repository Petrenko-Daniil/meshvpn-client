//go:build windows

//nolint:gosec // G103: fwpuclnt.dll calls take C structures by pointer.
package wfp

import (
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"runtime"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	fwpuclnt                    = windows.NewLazySystemDLL("fwpuclnt.dll")
	procEngineOpen0             = fwpuclnt.NewProc("FwpmEngineOpen0")
	procEngineClose0            = fwpuclnt.NewProc("FwpmEngineClose0")
	procTransactionBegin0       = fwpuclnt.NewProc("FwpmTransactionBegin0")
	procTransactionCommit0      = fwpuclnt.NewProc("FwpmTransactionCommit0")
	procTransactionAbort0       = fwpuclnt.NewProc("FwpmTransactionAbort0")
	procProviderAdd0            = fwpuclnt.NewProc("FwpmProviderAdd0")
	procProviderDeleteByKey0    = fwpuclnt.NewProc("FwpmProviderDeleteByKey0")
	procSubLayerAdd0            = fwpuclnt.NewProc("FwpmSubLayerAdd0")
	procSubLayerDeleteByKey0    = fwpuclnt.NewProc("FwpmSubLayerDeleteByKey0")
	procFilterAdd0              = fwpuclnt.NewProc("FwpmFilterAdd0")
	procFilterDeleteByID0       = fwpuclnt.NewProc("FwpmFilterDeleteById0")
	procFilterCreateEnumHandle0 = fwpuclnt.NewProc("FwpmFilterCreateEnumHandle0")
	procFilterEnum0             = fwpuclnt.NewProc("FwpmFilterEnum0")
	procFilterDestroyEnumHandle = fwpuclnt.NewProc("FwpmFilterDestroyEnumHandle0")
	procGetAppIDFromFileName0   = fwpuclnt.NewProc("FwpmGetAppIdFromFileName0")
	procFreeMemory0             = fwpuclnt.NewProc("FwpmFreeMemory0")
)

// call invokes a WFP function; they all return a DWORD error code.
func call(p *windows.LazyProc, args ...uintptr) error {
	r, _, _ := p.Call(args...)
	if r != 0 {
		return fmt.Errorf("%s: %w", p.Name, windows.Errno(r))
	}
	return nil
}

func isCode(err error, code uint32) bool {
	var e windows.Errno
	return errors.As(err, &e) && uint32(e) == code
}

// Firewall installs and removes the kill switch. The zero value is ready.
// Every method opens its own WFP engine handle and changes the filters in
// one transaction, so no process ever sees a half-applied set.
type Firewall struct{}

// Apply installs the plan of c, replacing every filter an earlier Apply
// (of this or any other process) left, atomically.
func (Firewall) Apply(c Config) error {
	plan, err := Plan(c)
	if err != nil {
		return err
	}
	// One app id per executable the plan names (the client and, if set,
	// the monitor); every filter is added in the same transaction below.
	apps := map[string]*fwpByteBlob{}
	defer func() {
		for _, b := range apps {
			freeMemory(unsafe.Pointer(&b))
		}
	}()
	for _, path := range []string{c.App, c.MonitorApp} {
		if path == "" || apps[path] != nil {
			continue
		}
		b, err := appID(path)
		if err != nil {
			return err
		}
		apps[path] = b
	}
	return withEngine(func(h uintptr) error {
		// Outside the transaction: an expected "already exists" must not
		// be able to doom it. The provider and the sublayer hold no rules.
		if err := ensureProviderAndSublayer(h); err != nil {
			return err
		}
		return transact(h, func() error {
			if err := deleteOurFilters(h); err != nil {
				return err
			}
			for _, f := range plan {
				if err := addFilter(h, f, apps); err != nil {
					return fmt.Errorf("wfp: filter %q: %w", f.String(), err)
				}
			}
			return nil
		})
	})
}

// Remove deletes the filters, the sublayer and the provider. Absent
// objects are fine: Remove is idempotent.
func (Firewall) Remove() error {
	return withEngine(func(h uintptr) error {
		if err := transact(h, func() error { return deleteOurFilters(h) }); err != nil {
			return err
		}
		if err := call(procSubLayerDeleteByKey0, h, uintptr(unsafe.Pointer(&SublayerKey))); err != nil && !isCode(err, fwpESublayerNotFound) {
			return err
		}
		if err := call(procProviderDeleteByKey0, h, uintptr(unsafe.Pointer(&ProviderKey))); err != nil && !isCode(err, fwpEProviderNotFound) {
			return err
		}
		return nil
	})
}

// Installed reports whether any filter of the provider is present.
func (Firewall) Installed() (bool, error) {
	var n int
	err := withEngine(func(h uintptr) error {
		ids, err := ourFilterIDs(h)
		n = len(ids)
		return err
	})
	return n > 0, err
}

func newSession(name *uint16) fwpmSession0 {
	// A non-dynamic session (flags == 0): objects added through it outlive the handle.
	return fwpmSession0{displayData: fwpmDisplayData0{name: name}}
}

func newProvider(name, desc *uint16) fwpmProvider0 {
	return fwpmProvider0{
		providerKey: ProviderKey,
		displayData: fwpmDisplayData0{name: name, description: desc},
		flags:       fwpmProviderFlagPersistent,
	}
}

func newSublayer(name, desc *uint16) fwpmSublayer0 {
	return fwpmSublayer0{
		subLayerKey: SublayerKey,
		displayData: fwpmDisplayData0{name: name, description: desc},
		flags:       fwpmSublayerFlagPersistent,
		providerKey: &ProviderKey,
		weight:      0xffff,
	}
}

func withEngine(fn func(h uintptr) error) error {
	name, err := windows.UTF16PtrFromString("MeshVPN kill switch")
	if err != nil {
		return err
	}
	session := newSession(name)
	var h uintptr
	err = call(procEngineOpen0, 0, rpcCAuthnWinNT, 0, uintptr(unsafe.Pointer(&session)), uintptr(unsafe.Pointer(&h)))
	runtime.KeepAlive(&session)
	runtime.KeepAlive(name)
	if err != nil {
		return fmt.Errorf("wfp: open engine (administrator rights needed): %w", err)
	}
	defer func() { _ = call(procEngineClose0, h) }()
	return fn(h)
}

func transact(h uintptr, fn func() error) error {
	if err := call(procTransactionBegin0, h, 0); err != nil {
		return err
	}
	if err := fn(); err != nil {
		_ = call(procTransactionAbort0, h)
		return err
	}
	return call(procTransactionCommit0, h)
}

func ensureProviderAndSublayer(h uintptr) error {
	name, err := windows.UTF16PtrFromString("MeshVPN")
	if err != nil {
		return err
	}
	desc, err := windows.UTF16PtrFromString("MeshVPN client kill switch")
	if err != nil {
		return err
	}
	defer runtime.KeepAlive(name)
	defer runtime.KeepAlive(desc)
	prov := newProvider(name, desc)
	err = call(procProviderAdd0, h, uintptr(unsafe.Pointer(&prov)), 0)
	runtime.KeepAlive(&prov)
	if err != nil && !isCode(err, fwpEAlreadyExists) {
		return err
	}
	sub := newSublayer(name, desc)
	err = call(procSubLayerAdd0, h, uintptr(unsafe.Pointer(&sub)), 0)
	runtime.KeepAlive(&sub)
	if err != nil && !isCode(err, fwpEAlreadyExists) {
		return err
	}
	return nil
}

// ourFilterIDs lists the filters of the client's provider.
func ourFilterIDs(h uintptr) ([]uint64, error) {
	var eh windows.Handle
	if err := call(procFilterCreateEnumHandle0, h, 0, uintptr(unsafe.Pointer(&eh))); err != nil {
		return nil, err
	}
	defer func() { _ = call(procFilterDestroyEnumHandle, h, uintptr(eh)) }()
	const page = 256
	var ids []uint64
	for {
		var entries **fwpmFilter0
		var n uint32
		if err := call(procFilterEnum0, h, uintptr(eh), page, uintptr(unsafe.Pointer(&entries)), uintptr(unsafe.Pointer(&n))); err != nil {
			return nil, err
		}
		if n == 0 || entries == nil {
			if entries != nil {
				freeMemory(unsafe.Pointer(&entries))
			}
			return ids, nil
		}
		for _, f := range unsafe.Slice(entries, n) {
			if f != nil && f.providerKey != nil && *f.providerKey == ProviderKey {
				ids = append(ids, f.filterID)
			}
		}
		freeMemory(unsafe.Pointer(&entries))
		if n < page {
			return ids, nil
		}
	}
}

func deleteOurFilters(h uintptr) error {
	ids, err := ourFilterIDs(h)
	if err != nil {
		return err
	}
	for _, id := range ids {
		// The id is a UINT64 passed by value: one register on the 64-bit
		// targets this client ships for (amd64, arm64).
		if err := call(procFilterDeleteByID0, h, uintptr(id)); err != nil && !isCode(err, fwpEFilterNotFound) {
			return err
		}
	}
	return nil
}

// appID returns the WFP app id of an executable path; free it with
// freeMemory.
func appID(path string) (*fwpByteBlob, error) {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	var blob *fwpByteBlob
	err = call(procGetAppIDFromFileName0, uintptr(unsafe.Pointer(p)), uintptr(unsafe.Pointer(&blob)))
	runtime.KeepAlive(p)
	if err != nil {
		return nil, fmt.Errorf("wfp: app id of %s: %w", path, err)
	}
	return blob, nil
}

func freeMemory(pp unsafe.Pointer) { _, _, _ = procFreeMemory0.Call(uintptr(pp)) }

var layerKeys = map[Layer]*windows.GUID{
	ConnectV4:    &layerALEAuthConnectV4,
	ConnectV6:    &layerALEAuthConnectV6,
	RecvAcceptV4: &layerALEAuthRecvAcceptV4,
	RecvAcceptV6: &layerALEAuthRecvAcceptV6,
}

func newFilter(name *uint16, f Filter, conds []fwpmFilterCondition0) (fwpmFilter0, error) {
	if f.Weight > MaxFilterWeight {
		return fwpmFilter0{}, fmt.Errorf("wfp: filter weight %d exceeds FWP_UINT8 maximum %d", f.Weight, MaxFilterWeight)
	}
	layerKey, ok := layerKeys[f.Layer]
	if !ok {
		return fwpmFilter0{}, fmt.Errorf("wfp: unknown layer %d", f.Layer)
	}
	var action uint32
	switch f.Action {
	case Permit:
		action = fwpActionPermit
	case Block:
		action = fwpActionBlock
	default:
		return fwpmFilter0{}, fmt.Errorf("wfp: unknown action %d", f.Action)
	}
	wf := fwpmFilter0{
		displayData:         fwpmDisplayData0{name: name},
		flags:               fwpmFilterFlagPersistent,
		providerKey:         &ProviderKey,
		layerKey:            *layerKey,
		subLayerKey:         SublayerKey,
		weight:              fwpValue0{typ: fwpUint8, value: uintptr(f.Weight)},
		numFilterConditions: uint32(len(conds)), //nolint:gosec // a handful of conditions
		action:              fwpmAction0{typ: action},
	}
	if len(conds) > 0 {
		wf.filterCondition = &conds[0]
	}
	return wf, nil
}

func buildConditions(f Filter, apps map[string]*fwpByteBlob) ([]fwpmFilterCondition0, []any, error) {
	var keep []any // Go memory referenced through uintptr fields
	conds := make([]fwpmFilterCondition0, len(f.Conditions))
	for i, c := range f.Conditions {
		fc := &conds[i]
		fc.matchType = fwpMatchEqual
		switch c.Field {
		case FieldLoopback:
			fc.fieldKey, fc.matchType = condFlags, fwpMatchFlagsAllSet
			fc.value = fwpValue0{typ: fwpUint32, value: fwpConditionFlagIsLoopback}
		case FieldLocalInterface:
			v := new(uint64)
			*v = c.Num
			keep = append(keep, v)
			fc.fieldKey = condLocalInterface
			fc.value = fwpValue0{typ: fwpUint64, value: uintptr(unsafe.Pointer(v))}
		case FieldAppID:
			app := apps[c.App]
			if app == nil {
				return nil, nil, fmt.Errorf("no app id for %s", c.App)
			}
			fc.fieldKey = condAppID
			fc.value = fwpValue0{typ: fwpByteBlobType, value: uintptr(unsafe.Pointer(app))}
		case FieldRemoteAddr:
			if !c.Prefix.IsValid() {
				return nil, nil, fmt.Errorf("invalid remote prefix %v", c.Prefix)
			}
			fc.fieldKey = condRemoteAddress
			a := c.Prefix.Addr()
			switch {
			case a.Is4() && c.Prefix.IsSingleIP():
				b := a.As4()
				fc.value = fwpValue0{typ: fwpUint32, value: uintptr(binary.BigEndian.Uint32(b[:]))}
			case a.Is4():
				b := a.As4()
				m := &fwpV4AddrAndMask{addr: binary.BigEndian.Uint32(b[:])}
				if c.Prefix.Bits() > 0 {
					m.mask = ^uint32(0) << (32 - c.Prefix.Bits())
				}
				keep = append(keep, m)
				fc.value = fwpValue0{typ: fwpV4AddrMaskType, value: uintptr(unsafe.Pointer(m))}
			case c.Prefix.IsSingleIP():
				b := new([16]byte)
				*b = a.As16()
				keep = append(keep, b)
				fc.value = fwpValue0{typ: fwpByteArray16, value: uintptr(unsafe.Pointer(b))}
			default:
				m := &fwpV6AddrAndMask{addr: a.As16(), prefixLength: uint8(c.Prefix.Bits())} //nolint:gosec // 0..128
				keep = append(keep, m)
				fc.value = fwpValue0{typ: fwpV6AddrMaskType, value: uintptr(unsafe.Pointer(m))}
			}
		case FieldRemotePort:
			if c.Num > math.MaxUint16 {
				return nil, nil, fmt.Errorf("remote port %d out of range", c.Num)
			}
			fc.fieldKey = condRemotePort
			fc.value = fwpValue0{typ: fwpUint16, value: uintptr(c.Num)}
		case FieldLocalPort, FieldICMPType: // the ICMP type is carried in the local port field
			if c.Num > math.MaxUint16 {
				return nil, nil, fmt.Errorf("local port/ICMP type %d out of range", c.Num)
			}
			fc.fieldKey = condLocalPort
			fc.value = fwpValue0{typ: fwpUint16, value: uintptr(c.Num)}
		case FieldProtocol:
			if c.Num > math.MaxUint8 {
				return nil, nil, fmt.Errorf("protocol %d out of range", c.Num)
			}
			fc.fieldKey = condProtocol
			fc.value = fwpValue0{typ: fwpUint8, value: uintptr(c.Num)}
		default:
			return nil, nil, fmt.Errorf("unknown field %d", c.Field)
		}
	}
	return conds, keep, nil
}

func addFilter(h uintptr, f Filter, apps map[string]*fwpByteBlob) error {
	conds, keep, err := buildConditions(f, apps)
	if err != nil {
		return err
	}
	name, err := windows.UTF16PtrFromString("MeshVPN " + f.Name)
	if err != nil {
		return err
	}
	wf, err := newFilter(name, f, conds)
	if err != nil {
		return err
	}
	var id uint64
	err = call(procFilterAdd0, h, uintptr(unsafe.Pointer(&wf)), 0, uintptr(unsafe.Pointer(&id)))
	runtime.KeepAlive(&wf)
	runtime.KeepAlive(&id)
	runtime.KeepAlive(keep)
	runtime.KeepAlive(conds)
	runtime.KeepAlive(name)
	return err
}

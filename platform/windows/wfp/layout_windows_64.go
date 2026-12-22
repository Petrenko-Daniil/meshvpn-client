//go:build windows && (amd64 || arm64)

package wfp

import "unsafe"

// Compile-time layout checks against the 64-bit Windows SDK sizes: a
// cross-build for windows/amd64 (`make build`) fails if a field is off.
var (
	_ [16]byte  = [unsafe.Sizeof(fwpmDisplayData0{})]byte{}
	_ [16]byte  = [unsafe.Sizeof(fwpByteBlob{})]byte{}
	_ [16]byte  = [unsafe.Sizeof(fwpValue0{})]byte{}
	_ [40]byte  = [unsafe.Sizeof(fwpmFilterCondition0{})]byte{}
	_ [20]byte  = [unsafe.Sizeof(fwpmAction0{})]byte{}
	_ [200]byte = [unsafe.Sizeof(fwpmFilter0{})]byte{}
	_ [64]byte  = [unsafe.Sizeof(fwpmProvider0{})]byte{}
	_ [72]byte  = [unsafe.Sizeof(fwpmSublayer0{})]byte{}
	_ [72]byte  = [unsafe.Sizeof(fwpmSession0{})]byte{}
	_ [8]byte   = [unsafe.Sizeof(fwpV4AddrAndMask{})]byte{}
	_ [17]byte  = [unsafe.Sizeof(fwpV6AddrAndMask{})]byte{}

	_ [8]byte   = [unsafe.Offsetof(fwpByteBlob{}.data)]byte{}
	_ [8]byte   = [unsafe.Offsetof(fwpValue0{}.value)]byte{}
	_ [24]byte  = [unsafe.Offsetof(fwpmFilterCondition0{}.value)]byte{}
	_ [40]byte  = [unsafe.Offsetof(fwpmFilter0{}.providerKey)]byte{}
	_ [64]byte  = [unsafe.Offsetof(fwpmFilter0{}.layerKey)]byte{}
	_ [80]byte  = [unsafe.Offsetof(fwpmFilter0{}.subLayerKey)]byte{}
	_ [96]byte  = [unsafe.Offsetof(fwpmFilter0{}.weight)]byte{}
	_ [112]byte = [unsafe.Offsetof(fwpmFilter0{}.numFilterConditions)]byte{}
	_ [120]byte = [unsafe.Offsetof(fwpmFilter0{}.filterCondition)]byte{}
	_ [128]byte = [unsafe.Offsetof(fwpmFilter0{}.action)]byte{}
	_ [152]byte = [unsafe.Offsetof(fwpmFilter0{}.providerContextKey)]byte{}
	_ [176]byte = [unsafe.Offsetof(fwpmFilter0{}.filterID)]byte{}
	_ [184]byte = [unsafe.Offsetof(fwpmFilter0{}.effectiveWeight)]byte{}
	_ [64]byte  = [unsafe.Offsetof(fwpmSublayer0{}.weight)]byte{}
	_ [64]byte  = [unsafe.Offsetof(fwpmSession0{}.kernelMode)]byte{}
)

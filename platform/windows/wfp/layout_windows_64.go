//go:build windows && (amd64 || arm64)

package wfp

import "unsafe"

// Compile-time layout checks against the 64-bit Windows SDK sizes: a
// cross-build for windows/amd64 (`make build`) fails if a field is off.
var (
	_ [200]byte = [unsafe.Sizeof(fwpmFilter0{})]byte{}
	_ [40]byte  = [unsafe.Sizeof(fwpmFilterCondition0{})]byte{}
	_ [64]byte  = [unsafe.Sizeof(fwpmProvider0{})]byte{}
	_ [72]byte  = [unsafe.Sizeof(fwpmSublayer0{})]byte{}
	_ [72]byte  = [unsafe.Sizeof(fwpmSession0{})]byte{}
	_ [16]byte  = [unsafe.Sizeof(fwpValue0{})]byte{}
	_ [152]byte = [unsafe.Offsetof(fwpmFilter0{}.providerContextKey)]byte{}
	_ [176]byte = [unsafe.Offsetof(fwpmFilter0{}.filterID)]byte{}
)

//go:build windows

package wfp

import "golang.org/x/sys/windows"

// Layouts of the fwpmtypes.h/fwptypes.h structures this package passes to
// fwpuclnt.dll. Only the fields the kill switch needs are named.

type fwpmDisplayData0 struct {
	name        *uint16
	description *uint16
}

type fwpByteBlob struct {
	size uint32
	data *uint8
}

type fwpValue0 struct {
	typ   uint32 // FWP_DATA_TYPE
	value uintptr
}

type fwpmFilterCondition0 struct {
	fieldKey  windows.GUID
	matchType uint32
	value     fwpValue0
}

type fwpmAction0 struct {
	typ        uint32
	filterType windows.GUID
}

type fwpmFilter0 struct {
	filterKey           windows.GUID
	displayData         fwpmDisplayData0
	flags               uint32
	providerKey         *windows.GUID
	providerData        fwpByteBlob
	layerKey            windows.GUID
	subLayerKey         windows.GUID
	weight              fwpValue0
	numFilterConditions uint32
	filterCondition     *fwpmFilterCondition0
	action              fwpmAction0
	_                   [4]byte // the C union after action is 8-aligned
	providerContextKey  windows.GUID
	reserved            *windows.GUID
	filterID            uint64
	effectiveWeight     fwpValue0
}

type fwpmProvider0 struct {
	providerKey  windows.GUID
	displayData  fwpmDisplayData0
	flags        uint32
	providerData fwpByteBlob
	serviceName  *uint16
}

type fwpmSublayer0 struct {
	subLayerKey  windows.GUID
	displayData  fwpmDisplayData0
	flags        uint32
	providerKey  *windows.GUID
	providerData fwpByteBlob
	weight       uint16
}

type fwpmSession0 struct {
	sessionKey           windows.GUID
	displayData          fwpmDisplayData0
	flags                uint32
	txnWaitTimeoutInMSec uint32
	processID            uint32
	sid                  *windows.SID
	username             *uint16
	kernelMode           int32
}

type fwpV4AddrAndMask struct {
	addr uint32 // host byte order
	mask uint32
}

type fwpV6AddrAndMask struct {
	addr         [16]byte
	prefixLength uint8
}

// FWP_DATA_TYPE values.
const (
	fwpUint8          = 1
	fwpUint16         = 2
	fwpUint32         = 3
	fwpUint64         = 4
	fwpByteArray16    = 11
	fwpByteBlobType   = 12
	fwpV4AddrMaskType = 0x100
	fwpV6AddrMaskType = 0x101
)

// FWP_MATCH_TYPE values.
const (
	fwpMatchEqual       = 0
	fwpMatchFlagsAllSet = 6
)

// Flags and action types.
const (
	fwpActionFlagTerminating = 0x00001000
	fwpActionBlock           = 0x1 | fwpActionFlagTerminating
	fwpActionPermit          = 0x2 | fwpActionFlagTerminating

	fwpmFilterFlagPersistent   = 0x1
	fwpmProviderFlagPersistent = 0x1
	fwpmSublayerFlagPersistent = 0x1
	fwpConditionFlagIsLoopback = 0x1

	rpcCAuthnWinNT = 10
)

// WFP error codes (fwpmu.h / winerror.h).
const (
	fwpEFilterNotFound   = 0x80320003
	fwpEProviderNotFound = 0x80320005
	fwpESublayerNotFound = 0x80320007
	fwpEAlreadyExists    = 0x80320009
)

func guid(d1 uint32, d2, d3 uint16, d4 ...byte) windows.GUID {
	g := windows.GUID{Data1: d1, Data2: d2, Data3: d3}
	copy(g.Data4[:], d4)
	return g
}

// Layer and condition keys (fwpmu.h).
var (
	layerALEAuthConnectV4    = guid(0xc38d57d1, 0x05a7, 0x4c33, 0x90, 0x4f, 0x7f, 0xbc, 0xee, 0xe6, 0x0e, 0x82)
	layerALEAuthConnectV6    = guid(0x4a72393b, 0x319f, 0x44bc, 0x84, 0xc3, 0xba, 0x54, 0xdc, 0xb3, 0xb6, 0xb4)
	layerALEAuthRecvAcceptV4 = guid(0xe1cd9fe7, 0xf4b5, 0x4273, 0x96, 0xc0, 0x59, 0x2e, 0x48, 0x7b, 0x86, 0x50)
	layerALEAuthRecvAcceptV6 = guid(0xa3b42c97, 0x9f04, 0x4672, 0xb8, 0x7e, 0xce, 0xe9, 0xc4, 0x83, 0x25, 0x7f)

	condFlags          = guid(0x632ce23b, 0x5167, 0x435c, 0x86, 0xd7, 0xe9, 0x03, 0x68, 0x4a, 0xa8, 0x0c)
	condLocalInterface = guid(0x4cd62a49, 0x59c3, 0x4969, 0xb7, 0xf3, 0xbd, 0xa5, 0xd3, 0x28, 0x90, 0xa4)
	condAppID          = guid(0xd78e1e87, 0x8644, 0x4ea5, 0x94, 0x37, 0xd8, 0x09, 0xec, 0xef, 0xc9, 0x71)
	condRemoteAddress  = guid(0xb235ae9a, 0x1d64, 0x49b8, 0xa4, 0x4c, 0x5f, 0xf3, 0xd9, 0x09, 0x50, 0x45)
	condRemotePort     = guid(0xc35a604d, 0xd22b, 0x4e1a, 0x91, 0xb4, 0x68, 0xf6, 0x74, 0xee, 0x67, 0x4b)
	condLocalPort      = guid(0x0c1ba1af, 0x5765, 0x453f, 0xaf, 0x22, 0xa8, 0xf7, 0x91, 0xac, 0x77, 0x5b)
	condProtocol       = guid(0x3971ef2b, 0x623e, 0x4f9a, 0x8c, 0xb1, 0x6e, 0x79, 0xb8, 0x06, 0xb9, 0xa7)
)

// Keys of the client's own WFP objects. They are fixed so that any
// process (a restarted agent, `meshvpn down`) finds what an earlier one
// left.
var (
	ProviderKey = guid(0x1c2d152e, 0x7342, 0x429d, 0xa1, 0x23, 0xdc, 0x05, 0xa9, 0x34, 0xdf, 0x44)
	SublayerKey = guid(0xbb2141b0, 0x0f53, 0x4848, 0x80, 0xde, 0xf1, 0xd4, 0xad, 0xc3, 0x93, 0xeb)
)

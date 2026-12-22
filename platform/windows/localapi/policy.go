// Package localapi implements the Windows named-pipe transport and peer
// authentication for the local agent IPC API (ADR-0039 §3.1, §4.2, §12 D2).
//
// The security decisions (pipe descriptor, pipe flags, peer tier) are in this
// file and build on every platform, so that they are tested without Windows.
// The Win32 calls are in the windows-only files.
package localapi

import (
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"

	agentapi "meshvpn.local/client/localapi"
)

// OperatorSIDFile is the name of the file in the service data directory that
// records the SID of the user who ran `service install` (ADR-0039 §12 D2).
const OperatorSIDFile = "ipc-operator-sid"

// Well-known SIDs used by the descriptor and the peer checks.
const (
	sidSystem         = "S-1-5-18"
	sidAdministrators = "S-1-5-32-544"
	sidAnonymous      = "S-1-5-7"
	sidNetwork        = "S-1-5-2"
)

// operatorAccessMask is what the operator may do with the pipe:
// FILE_READ_DATA, FILE_WRITE_DATA, FILE_READ_EA, FILE_READ_ATTRIBUTES,
// FILE_WRITE_ATTRIBUTES, READ_CONTROL and SYNCHRONIZE. It deliberately is not
// GENERIC_WRITE: for a pipe that includes FILE_APPEND_DATA, which is
// FILE_CREATE_PIPE_INSTANCE. WRITE_DAC, WRITE_OWNER and DELETE are absent too.
//
// A client must therefore ask for FILE_GENERIC_READ|FILE_WRITE_DATA (or less);
// opening with GENERIC_WRITE is denied for a non-elevated operator.
const operatorAccessMask = 0x12018b

// CreateNamedPipe flags (winbase.h).
const (
	pipeAccessDuplex      = 0x00000003
	flagOverlapped        = 0x40000000
	flagFirstPipeInstance = 0x00080000

	// PIPE_TYPE_BYTE, PIPE_READMODE_BYTE and PIPE_WAIT are all zero.
	pipeRejectRemoteClients = 0x00000008
)

const pipeMode uint32 = pipeRejectRemoteClients

// openMode returns the CreateNamedPipe open mode. first must be set for the
// instance that claims the name, so that creation fails if another process
// already owns it (pipe-name squatting).
func openMode(first bool) uint32 {
	mode := uint32(pipeAccessDuplex | flagOverlapped)
	if first {
		mode |= flagFirstPipeInstance
	}
	return mode
}

// ValidateOperatorSID accepts only the SID of an individual account: a local or
// domain user (S-1-5-21-…) or an Entra ID user (S-1-12-1-…). Groups such as
// Everyone or Users are refused. The check also keeps arbitrary text out of the
// SDDL string.
func ValidateOperatorSID(sid string) error {
	parts := strings.Split(sid, "-")
	if len(parts) < 4 || parts[0] != "S" || parts[1] != "1" {
		return errors.New("localapi: operator SID is not a SID")
	}
	for _, p := range parts[2:] {
		v, err := strconv.ParseUint(p, 10, 32)
		if err != nil || strconv.FormatUint(v, 10) != p {
			return errors.New("localapi: operator SID is not a SID")
		}
	}
	switch {
	case parts[2] == "5" && parts[3] == "21" && len(parts) == 8:
		switch parts[7] {
		case "513", "514", "515": // Domain Users, Domain Guests, Domain Computers
			return errors.New("localapi: operator SID names a group")
		}
		return nil
	case parts[2] == "12" && parts[3] == "1" && len(parts) == 8:
		return nil
	}
	return fmt.Errorf("localapi: operator SID %s is not a user account", sid)
}

// BuildSDDL returns the pipe security descriptor: owner Administrators and a
// protected DACL with full access for SYSTEM and Administrators and, when
// operatorSID is not empty, read/write for that user. Nothing else is granted,
// so Everyone, Anonymous, Network and remote logons have no access of their own.
func BuildSDDL(operatorSID string) (string, error) {
	sddl := "O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)"
	if operatorSID == "" {
		return sddl, nil
	}
	if err := ValidateOperatorSID(operatorSID); err != nil {
		return "", err
	}
	return sddl + fmt.Sprintf("(A;;0x%x;;;%s)", operatorAccessMask, operatorSID), nil
}

// Token group attributes and integrity levels (winnt.h).
const (
	groupEnabled     = 0x00000004
	groupUseDenyOnly = 0x00000010

	integrityMedium = 0x2000
)

// Group is one group SID of a client token.
type Group struct {
	SID        string
	Attributes uint32
}

// TokenInfo is what the agent reads from a client's impersonation token.
type TokenInfo struct {
	UserSID string
	Groups  []Group
	// Integrity is the mandatory integrity level RID.
	Integrity uint32
}

// Tier is the authorization level of a client (ADR-0039 §4.3).
type Tier int

// Tiers, from no access to full access.
const (
	TierDenied Tier = iota
	// TierOperator is the user recorded at service install.
	TierOperator
	// TierAdmin is SYSTEM or an elevated member of Administrators.
	TierAdmin
)

// Classify applies the peer checks of ADR-0039 §4.2. Anything not explicitly
// recognized is denied.
func Classify(t TokenInfo, operatorSID string) Tier {
	if t.UserSID == "" || t.UserSID == sidAnonymous || t.UserSID == sidNetwork {
		return TierDenied
	}
	for _, g := range t.Groups {
		// Whatever its attributes, such a group marks a logon we do not serve.
		if g.SID == sidAnonymous || g.SID == sidNetwork {
			return TierDenied
		}
	}
	if t.Integrity < integrityMedium {
		return TierDenied
	}
	if t.UserSID == sidSystem || hasEnabledGroup(t, sidAdministrators) {
		return TierAdmin
	}
	if operatorSID != "" && ValidateOperatorSID(operatorSID) == nil && t.UserSID == operatorSID {
		return TierOperator
	}
	return TierDenied
}

func hasEnabledGroup(t TokenInfo, sid string) bool {
	for _, g := range t.Groups {
		// A non-elevated administrator carries the group as deny-only.
		if g.SID == sid && g.Attributes&groupEnabled != 0 && g.Attributes&groupUseDenyOnly == 0 {
			return true
		}
	}
	return false
}

// The server identifies peers by numeric ids. Windows has SIDs, so each tier
// maps to one fixed id: administrators act as root, the operator as one
// ordinary user (and is subject to the per-user connection cap).
const operatorID = 1

// PeerFor returns the server identity of an authorized client. A denied tier
// maps to ids the server rejects.
func PeerFor(tier Tier, pid int32) agentapi.Peer {
	switch tier {
	case TierAdmin:
		return agentapi.Peer{PID: pid}
	case TierOperator:
		return agentapi.Peer{PID: pid, UID: operatorID, GID: operatorID}
	}
	return agentapi.Peer{PID: pid, UID: math.MaxUint32, GID: math.MaxUint32}
}

// AuthPolicy returns the server policy matching PeerFor. Both authorized tiers
// get all v1 commands (the ADR-0039 §4.3 default).
func AuthPolicy() agentapi.AuthPolicy {
	return agentapi.AuthPolicy{AllowRoot: true, AllowedUIDs: []uint32{operatorID}}
}

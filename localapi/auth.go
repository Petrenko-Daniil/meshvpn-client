// Package localapi implements the agent side of the local IPC API server
// (ADR-0039) on top of the wire contract in spec/localapi.
package localapi

import (
	"math"
	"slices"

	spec "meshvpn.local/spec/localapi"
)

// Peer carries the kernel-authenticated identity of a connected IPC peer.
// PID is audit/logging only and is never used as an authorization primitive.
type Peer struct {
	PID int32
	UID uint32
	GID uint32
}

// AuthPolicy authorizes IPC peers to connect and to invoke commands
// (ADR-0039 §4.1, §4.3). The zero value denies all peers (fail closed).
type AuthPolicy struct {
	// AllowRoot authorizes uid == 0 for both read and mutating commands.
	AllowRoot bool
	// AllowedUIDs lists explicitly authorized non-root UIDs.
	AllowedUIDs []uint32
	// AllowedGIDs lists authorized IPC group GIDs (e.g. "meshvpn").
	AllowedGIDs []uint32

	// RestrictControlToElevated, when true, restricts mutating commands
	// (connect, disconnect, import) to root (if AllowRoot), ControlUIDs, or
	// ControlGIDs rather than the broader AllowedUIDs/AllowedGIDs set.
	RestrictControlToElevated bool
	// ControlUIDs lists UIDs allowed to run mutating commands when
	// RestrictControlToElevated is true.
	ControlUIDs []uint32
	// ControlGIDs lists group GIDs allowed to run mutating commands when
	// RestrictControlToElevated is true.
	ControlGIDs []uint32

	// LookupGroups optionally resolves supplementary group IDs for uid when a
	// peer's primary GID does not match an allowed group. Failures fail closed.
	LookupGroups func(uid uint32) ([]uint32, error)
}

// IsMutatingCommand reports whether cmd mutates agent state (ADR-0039 §6).
func IsMutatingCommand(cmd string) bool {
	switch cmd {
	case spec.CmdConnect, spec.CmdDisconnect, spec.CmdImport:
		return true
	default:
		return false
	}
}

// AuthorizeConnect reports whether peer may open an IPC session at all
// (ADR-0039 §4.1). Runs before reading or allocating any request body.
func (p AuthPolicy) AuthorizeConnect(peer Peer) bool {
	if !validPeerIDs(peer) {
		return false
	}
	if p.AllowRoot && peer.UID == 0 {
		return true
	}
	if slices.Contains(p.AllowedUIDs, peer.UID) {
		return true
	}
	if p.matchAnyGroup(peer, p.AllowedGIDs) {
		return true
	}
	if p.RestrictControlToElevated {
		if slices.Contains(p.ControlUIDs, peer.UID) || p.matchAnyGroup(peer, p.ControlGIDs) {
			return true
		}
	}
	return false
}

// AuthorizeCommand reports whether peer may invoke cmd (ADR-0039 §4.3).
func (p AuthPolicy) AuthorizeCommand(peer Peer, cmd string) bool {
	if !p.AuthorizeConnect(peer) {
		return false
	}
	if !p.RestrictControlToElevated || !IsMutatingCommand(cmd) {
		return true
	}
	if p.AllowRoot && peer.UID == 0 {
		return true
	}
	if slices.Contains(p.ControlUIDs, peer.UID) {
		return true
	}
	return p.matchAnyGroup(peer, p.ControlGIDs)
}

func (p AuthPolicy) matchAnyGroup(peer Peer, gids []uint32) bool {
	if len(gids) == 0 {
		return false
	}
	if slices.Contains(gids, peer.GID) {
		return true
	}
	if p.LookupGroups == nil {
		return false
	}
	groups, err := p.LookupGroups(peer.UID)
	if err != nil {
		return false
	}
	for _, g := range groups {
		if g == math.MaxUint32 {
			continue
		}
		if slices.Contains(gids, g) {
			return true
		}
	}
	return false
}

func validPeerIDs(peer Peer) bool {
	return peer.UID != math.MaxUint32 && peer.GID != math.MaxUint32
}

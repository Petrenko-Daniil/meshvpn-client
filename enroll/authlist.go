package enroll

import (
	"bytes"
	"context"
	"encoding/hex"
	"math/rand/v2"
	"slices"
	"strings"
	"time"

	"meshvpn.local/core/bundle"
	"meshvpn.local/core/chain"
	"meshvpn.local/core/hlc"
	"meshvpn.local/core/oplog"
)

// The signed authority list on a device (ADR-0042, spec/proto/authority/README.md
// §4.8). Nothing here may lock a user out: whenever the stored list cannot be
// used, the addresses of the invite (State.Authorities) are used instead.

// rotateInterval is how often a round must start with another authority.
const rotateInterval = time.Hour

// StoredList is the authority list a device holds, kept in state.json so it is
// replaced atomically with the bundle metadata.
type StoredList struct {
	// Op is the signed AuthorityList op accepted last.
	Op []byte `json:"op"`
	// Prev is the list op in use before Op, kept as a fallback while Op is
	// unconfirmed. Empty means the invite's authorities.
	Prev []byte `json:"prev_op,omitempty"`
	// Confirmed is set once an entry of Op has answered with a valid bundle.
	Confirmed bool `json:"confirmed,omitempty"`
}

func (l *StoredList) clone() *StoredList {
	if l == nil {
		return nil
	}
	return &StoredList{Op: bytes.Clone(l.Op), Prev: bytes.Clone(l.Prev), Confirmed: l.Confirmed}
}

// afterInvite is the stored list after a re-enrollment of the same device: it
// stays as the version floor, with the new invite as its fallback.
func (l *StoredList) afterInvite() *StoredList {
	if l == nil {
		return nil
	}
	return &StoredList{Op: bytes.Clone(l.Op)}
}

// buildChain returns the chain of the AUMs of a verified or installed bundle,
// or nil if they do not form one.
func buildChain(aums [][]byte) *chain.Chain {
	c := chain.New()
	for _, raw := range aums {
		if _, err := c.Add(raw); err != nil {
			return nil
		}
	}
	if _, ok := c.Head(); !ok {
		return nil
	}
	return c
}

// nextList applies the list of the verified bundle v, served by served (nil for
// a bundle from a file), to the stored list cur. A rejected list leaves cur in
// place and is returned as err; it does not affect the bundle.
func nextList(cur *StoredList, v *bundle.Verified, served *Authority, nowHLC uint64) (next *StoredList, err error) {
	next = cur.clone()
	if raw := v.AuthorityList(); len(raw) > 0 {
		c := buildChain(v.Bundle.Chain)
		if c == nil {
			return next, nil
		}
		var stored []byte
		if cur != nil {
			stored = cur.Op
		}
		list, result, lerr := oplog.AcceptAuthorityList(c, raw, stored, hlc.FromUint64(nowHLC))
		switch {
		case lerr != nil:
			err = lerr
		case result == oplog.ListAccepted:
			next = &StoredList{Op: list.Raw}
			switch {
			case cur == nil:
			case cur.Confirmed:
				next.Prev = bytes.Clone(cur.Op)
			default:
				next.Prev = bytes.Clone(cur.Prev)
			}
		}
	}
	if next != nil && !next.Confirmed && served != nil {
		if l, perr := oplog.ParseAuthorityList(next.Op); perr == nil && listed(l.Entries, *served) {
			next.Confirmed, next.Prev = true, nil
		}
	}
	return next, err
}

func sameList(a, b *StoredList) bool {
	if a == nil || b == nil {
		return a == b
	}
	return a.Confirmed == b.Confirmed && bytes.Equal(a.Op, b.Op) && bytes.Equal(a.Prev, b.Prev)
}

// listed reports whether a, as dialed, is one of the entries: the same URL
// authenticated with the entry's key.
func listed(entries []oplog.AuthorityEntry, a Authority) bool {
	url := strings.TrimRight(a.URL, "/")
	for _, e := range entries {
		for _, u := range e.URLs {
			if strings.TrimRight(u.URL, "/") != url {
				continue
			}
			if (u.WebPKI && a.WebPKI && a.PinKey == "" && a.PinID == "") ||
				strings.EqualFold(a.PinKey, hex.EncodeToString(e.SignKey)) ||
				strings.EqualFold(a.PinID, hex.EncodeToString(e.NodeID)) {
				return true
			}
		}
	}
	return false
}

// listAuthorities returns the addresses of the list op raw, skipping entries
// whose issuer key c no longer has. It is empty if the list cannot be used.
func listAuthorities(raw []byte, c *chain.Chain) []Authority {
	if len(raw) == 0 {
		return nil
	}
	l, err := oplog.ParseAuthorityList(raw)
	if err != nil {
		return nil
	}
	entries := l.Entries
	if c != nil {
		entries = oplog.UsableAuthorityEntries(c, entries)
	}
	var out []Authority
	for _, e := range entries {
		for _, u := range e.URLs {
			a := Authority{URL: u.URL, WebPKI: u.WebPKI}
			if !u.WebPKI {
				a.PinKey = hex.EncodeToString(e.SignKey)
			}
			if a.Validate() == nil {
				out = append(out, a)
			}
		}
	}
	return out
}

// signerRevoked reports whether the author of the list op raw is revoked in
// full mode at the head of c.
func signerRevoked(raw []byte, c *chain.Chain) bool {
	if c == nil {
		return false
	}
	op, err := oplog.Decode(raw)
	if err != nil || len(op.Author.Key) != len(chain.KeyID{}) {
		return false
	}
	head, _ := c.Head()
	st, ok := c.State(head)
	if !ok {
		return false
	}
	mode, revoked := st.Revoked(chain.KeyID(op.Author.Key))
	return revoked && mode == chain.RevokeFull
}

// authorityTiers returns the addresses to try for s: current first, fallback
// only after all of current. The stored list is checked against the chain of
// the installed bundle on every call, so a chain change takes effect at once.
func (st *Store) authorityTiers(s *State) (current, fallback []Authority) {
	l := s.AuthorityList
	if l == nil {
		return s.Authorities, nil
	}
	c := st.activeChain()
	previous := listAuthorities(l.Prev, c)
	if len(previous) == 0 {
		previous = s.Authorities
	}
	current = listAuthorities(l.Op, c)
	if len(current) == 0 {
		return previous, nil
	}
	if !l.Confirmed {
		fallback = append(fallback, previous...)
	}
	// A list signed with a revoked key stays usable, but not exclusively.
	if signerRevoked(l.Op, c) {
		fallback = append(fallback, s.Authorities...)
	}
	seen := make(map[Authority]bool, len(current)+len(fallback))
	for _, a := range current {
		seen[a] = true
	}
	fallback = slices.DeleteFunc(fallback, func(a Authority) bool {
		dup := seen[a]
		seen[a] = true
		return dup
	})
	return current, fallback
}

// activeChain returns the chain of the installed bundle, or nil if there is none.
func (st *Store) activeChain() *chain.Chain {
	raw, err := st.LoadActiveBundleRaw()
	if err != nil {
		return nil
	}
	b, err := bundle.DecodeBundle(raw)
	if err != nil {
		return nil
	}
	return buildChain(b.Chain)
}

// AuthorityListStatus describes the authority addresses a device uses, for
// `meshvpn status` and `meshvpn doctor`. It never holds secret path parts in
// its text; callers print URLs through authurl.Redact.
type AuthorityListStatus struct {
	// Source is "signed list" (the stored list), "previous list" (the list
	// before it, used because the stored one is unusable) or "invite".
	Source string
	// Addresses are the primary addresses in use, in stored order.
	Addresses []Authority
	// Fallback is the number of addresses tried only after Addresses.
	Fallback int
	// Confirmed reports whether an entry of the stored list has answered.
	Confirmed bool
	// Unusable is set when the stored list has no usable entry on the
	// installed chain; SignerRevoked when its signer is revoked in full mode.
	Unusable      bool
	SignerRevoked bool
	// Rejected is set when the stored list cannot be relied on: Unusable or
	// SignerRevoked. The bundle-time rejection reason is not persisted.
	Rejected bool
}

// AuthorityListStatus reports the addresses in use for s and the state of its
// stored authority list against the installed chain.
func (st *Store) AuthorityListStatus(s *State) AuthorityListStatus {
	out := AuthorityListStatus{Source: "invite"}
	if s == nil {
		return out
	}
	current, fallback := st.authorityTiers(s)
	out.Addresses = current
	out.Fallback = len(fallback)
	l := s.AuthorityList
	if l == nil {
		return out
	}
	c := st.activeChain()
	out.Confirmed = l.Confirmed
	switch {
	case len(listAuthorities(l.Op, c)) > 0:
		out.Source = "signed list"
	case len(listAuthorities(l.Prev, c)) > 0:
		out.Source = "previous list"
	}
	if len(l.Op) > 0 {
		out.Unusable = len(listAuthorities(l.Op, c)) == 0
		out.SignerRevoked = signerRevoked(l.Op, c)
		out.Rejected = out.Unusable || out.SignerRevoked
	}
	return out
}

// Authorities returns the authority addresses in use for s: those of the
// stored authority list with its fallbacks, or the invite's without a list.
func (st *Store) Authorities(s *State) []Authority {
	if s == nil {
		return nil
	}
	current, fallback := st.authorityTiers(s)
	return append(slices.Clone(current), fallback...)
}

// roundOrder returns the order of one round (spec §4.8): in each tier the last
// successful address first and the rest in random order. Once an hour the last
// successful one goes last instead. Addresses a timed-out round already tried
// move behind the others.
func (m *Manager) roundOrder(s *State, current, fallback []Authority) (order []Authority, rotated bool) {
	rotate := s.RotatedAt == 0 || m.Store.now().Sub(time.Unix(s.RotatedAt, 0)).Abs() >= rotateInterval
	// Without an earlier rotation time there is nothing to rotate yet.
	moveLast := rotate && s.RotatedAt != 0
	tier := func(as []Authority) []Authority {
		as = slices.Clone(as)
		shuffle := m.shuffle
		if shuffle == nil {
			shuffle = func(a []Authority) {
				rand.Shuffle(len(a), func(i, j int) { a[i], a[j] = a[j], a[i] })
			}
		}
		shuffle(as)
		rank := func(a Authority) int {
			switch {
			case a.URL != s.LastAuthority:
				return 1
			case moveLast:
				return 2
			}
			return 0
		}
		slices.SortStableFunc(as, func(a, b Authority) int { return rank(a) - rank(b) })
		return as
	}
	order = append(tier(current), tier(fallback)...)
	tried := func(a Authority) int {
		if m.tried[a.URL] {
			return 1
		}
		return 0
	}
	slices.SortStableFunc(order, func(a, b Authority) int { return tried(a) - tried(b) })
	return order, rotate
}

// noteTimedOut remembers what a round that ran out of time has tried.
func (m *Manager) noteTimedOut(attempted, order []Authority) {
	next := make(map[string]bool, len(m.tried)+len(attempted))
	for u := range m.tried {
		next[u] = true
	}
	for _, a := range attempted {
		next[a.URL] = true
	}
	// Once every address had its turn, start over.
	if !slices.ContainsFunc(order, func(a Authority) bool { return !next[a.URL] }) {
		next = nil
	}
	m.tried = next
}

// rememberAuthority stores the address that answered and when the rotation
// happened. It is best effort: failing only affects the next round's order.
func (m *Manager) rememberAuthority(ctx context.Context, s *State, url string, rotated bool) {
	m.tried = nil
	unlock, err := m.Store.lockContext(ctx)
	if err != nil {
		return
	}
	defer unlock()
	cur, err := m.Store.LoadState()
	if err != nil || !strings.EqualFold(cur.NetworkID, s.NetworkID) || !strings.EqualFold(cur.DeviceID, s.DeviceID) {
		return
	}
	if cur.LastAuthority == url && !rotated {
		return
	}
	cur.LastAuthority = url
	if rotated {
		cur.RotatedAt = m.Store.now().Unix()
	}
	if err := m.Store.SaveState(cur); err != nil && m.Log != nil {
		m.Log.Warn("last authority not saved", "err", err.Error())
	}
}

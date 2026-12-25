package group_blocks

import (
	"net/netip"
	"slices"
	"time"

	contract "github.com/deutschland-schild/schild/contract/cluster"
	"github.com/deutschland-schild/schild/contract/decisions"
)

// NoteErased records an erasure for key at timestamp at with record expiry
// until, keeping the newest at timestamp. Safe for concurrent use.
func (s *State) NoteErased(key Key, at, until time.Time) {
	s.emu.Lock()
	if s.erased == nil {
		s.erased = map[Key]erasure{}
	}
	if cur, ok := s.erased[key]; !ok || at.After(cur.At) {
		s.erased[key] = erasure{At: at, Until: until}
	}
	s.emu.Unlock()
}

// NoteErasedRecord extracts the client key and timestamps from an erasure
// record and stores it via NoteErased. Safe for concurrent use.
func (s *State) NoteErasedRecord(ip netip.Addr, rec *contract.Record) (Key, bool) {
	key, _ := keyOf(ip)
	if !key.IsValid() {
		return key, false
	}
	until, _ := rec.ExpiresAt()
	s.NoteErased(key, contract.HLCTime(rec.HLC), until)
	return key, true
}

// ErasedBefore reports whether key was erased and a block starting at since
// lies before the erasure or within contract.MaxClockAhead after it. Because
// records carry since in whole seconds, since is truncated to whole seconds so
// the deciding node and receiving nodes always agree. Safe for concurrent use.
func (s *State) ErasedBefore(key Key, since time.Time) bool {
	s.emu.Lock()
	defer s.emu.Unlock()
	e, ok := s.erased[key]
	return ok && !since.Truncate(time.Second).After(e.At.Add(contract.MaxClockAhead))
}

// pruneErased drops expired erasure entries at most once per erasurePruneInterval.
// Safe for concurrent use.
func (s *State) pruneErased(now time.Time) {
	s.emu.Lock()
	defer s.emu.Unlock()
	if now.Sub(s.pruned) < erasurePruneInterval {
		return
	}
	s.pruned = now
	for key, e := range s.erased {
		if !e.Until.IsZero() && !e.Until.After(now) {
			delete(s.erased, key)
		}
	}
}

// hasErasures reports whether any erasure entries are currently tracked.
// Safe for concurrent use.
func (s *State) hasErasures() bool {
	s.emu.Lock()
	n := len(s.erased)
	s.emu.Unlock()
	return n > 0
}

// ShouldRefuse reports whether an incoming incident_blocks record must be
// refused by the cluster store because it is already lifted or covered by an
// erasure. Safe to call without the caller's main lock.
func (s *State) ShouldRefuse(rec *contract.Record, selfOrigin string, isLifted func(incident decisions.Incident) bool) bool {
	b, ok := decodeBlockRecord(rec, selfOrigin)
	if !ok {
		return false
	}
	if isLifted != nil && isLifted(b.Incident) {
		return true
	}
	return s.ErasedBefore(b.Key, b.Since)
}

// Hold evaluates an incoming incident_blocks record and updates State
// accordingly, returning the action the caller must perform on the cluster
// store and local engine.
func (s *State) Hold(rec *contract.Record, selfOrigin string, opts HoldOptions) HoldDecision {
	b, ok := decodeBlockRecord(rec, selfOrigin)
	now := s.Now()
	if !ok || !b.Until.After(now) {
		return HoldDecision{Action: HoldIgnore}
	}
	incident := b.Incident
	if opts.Lifted != nil && opts.Lifted(incident) {
		s.Remove(incident)
		return HoldDecision{Action: HoldDropAndLift, Block: b}
	}
	if s.ErasedBefore(b.Key, b.Since) {
		s.Remove(incident)
		return HoldDecision{Action: HoldDropAndForget, Block: b}
	}
	if !b.Self {
		liftNoted := opts.LiftNoted != nil && opts.LiftNoted(incident)
		if liftNoted || (s.ReleasedBeforeAt(b.Key, b.Since, now) && opts.TryLiftReleased != nil && opts.TryLiftReleased(b)) {
			s.Remove(incident)
			return HoldDecision{Action: HoldDropAndLift, Block: b}
		}
	}
	cur := s.held[incident]
	if cur != nil {
		s.Remove(incident)
	}
	s.Put(b)
	return HoldDecision{Action: HoldStored, Block: b, NewForeign: cur == nil && !b.Self}
}

// SelectToStart picks the held block for key that should start now: among
// non-expired, non-lift-noted, non-excepted held blocks, the one with the
// latest Until wins (tie-broken by lexicographically smallest incident ID).
func (s *State) SelectToStart(key Key, opts StartOptions) *Block {
	now := s.Now()
	var next *Block
	for incident := range s.clients[key] {
		b := s.held[incident]
		if !b.Until.After(now) || (opts.LiftNoted != nil && opts.LiftNoted(incident)) || isExcepted(key, b.Source, b.Self, opts.HasException, now) {
			continue
		}
		if next == nil || b.Until.After(next.Until) || (b.Until.Equal(next.Until) && incident.Compare(next.Incident) < 0) {
			next = b
		}
	}
	return next
}

// ApplyErasure removes all held blocks for key that are covered by an erasure
// and returns them so the caller can drop their cluster records.
func (s *State) ApplyErasure(key Key) []*Block {
	var dropped []*Block
	for incident := range s.clients[key] {
		if b := s.held[incident]; s.ErasedBefore(key, b.Since) {
			dropped = append(dropped, b)
			s.Remove(incident)
		}
	}
	return dropped
}

// ClientIncidents returns the sorted, deduplicated list of incident IDs known
// for key from activeIncident (if non-empty) and the held cluster blocks.
func (s *State) ClientIncidents(key Key, activeIncident decisions.Incident) []decisions.Incident {
	var out []decisions.Incident
	if !activeIncident.IsZero() {
		out = append(out, activeIncident)
	}
	for incident := range s.clients[key] {
		if activeIncident.IsZero() || incident != activeIncident {
			out = append(out, incident)
		}
	}
	slices.SortFunc(out, decisions.Incident.Compare)
	return out
}

// ResolveIncidentKey determines the client key of an incident from the local
// engine key, the held cluster block, or the stored IP fallback.
func (s *State) ResolveIncidentKey(incident decisions.Incident, engineKey Key, engineOK bool, storedIP string) (Key, bool) {
	if engineOK {
		return engineKey, true
	}
	if b := s.held[incident]; b != nil {
		return b.Key, true
	}
	if ip, err := netip.ParseAddr(storedIP); err == nil {
		key, _ := keyOf(ip)
		return key, key.IsValid()
	}
	return Key{}, false
}

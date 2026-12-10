// Package blockrules implements the pure domain rules for cluster-wide
// incident blocks, lifts, releases, and erasures (contracts/cluster.md
// section 5, D109).
//
// It has no database, HTTP, or cluster-transport dependencies. All time
// lookups flow through an injectable clock so every rule can be verified
// deterministically in unit tests.
package blockrules

import (
	"encoding/base64"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	contract "github.com/deutschland-schild/schild/contract/cluster"
)

const (
	// BlocksPerTick bounds how many locally decided blocks leave a node per round.
	BlocksPerTick = 50
	// LiftsPerTick bounds how many locally noted lifts leave a node per round.
	LiftsPerTick = 50
	// StartsPerTick bounds how many held blocks a round starts for clients that
	// have none: a full block table evicts one block for each it takes, so a
	// round must not turn that into unbounded work.
	StartsPerTick = 200
	// DefaultMaxBlocks is the default cap of held running blocks above which a
	// node holds back publishing further blocks (contracts/cluster.md section 13).
	DefaultMaxBlocks = 20000
	// LiftKeep is how long a lift record stays: as long as any prior block
	// could still run.
	LiftKeep = contract.MaxBlockS*time.Second + time.Hour
	// ReleaseKeep is how long a node remembers that a client was released on it.
	ReleaseKeep = 24 * time.Hour
	// ReleasesMax bounds how many client releases are remembered in memory.
	ReleasesMax = 4096
	// ErasurePruneInterval is how often expired erasures are pruned.
	ErasurePruneInterval = time.Minute

	// AgentSource is the prefix of a block set via the agent API.
	AgentSource = "agent:"
	// DashboardSource is the source of a block set manually in the dashboard.
	DashboardSource = "dashboard"
)

// Key is the client key used for blocks: IPv4 /32 or IPv6 /64.
type Key = netip.Prefix

// Block is a single cluster block record held by a node.
type Block struct {
	Key      Key
	Bits     int
	Scenario string
	Since    time.Time
	Until    time.Time
	Level    int
	Incident string
	EventID  string
	NetClass string
	Duration time.Duration
	// Node is the name of the node that decided the block; Self reports
	// whether that node is this node.
	Node string
	Self bool
}

// Erasure records when the cluster erased a client and until when the erasure
// record is retained.
type Erasure struct {
	At    time.Time
	Until time.Time
}

// RunningBlock is a snapshot of a block currently running in the local engine,
// passed into State.Reconcile.
type RunningBlock struct {
	Key      Key
	Bits     int
	Scenario string
	Since    time.Time
	Until    time.Time
	Level    int
	Incident string
	EventID  string
	NetClass string
	Duration time.Duration
	Taken    bool
}

// HoldAction describes what the caller must do after State.Hold evaluates an
// incoming incident_blocks record.
type HoldAction int

const (
	// HoldIgnore means the record is invalid or already expired.
	HoldIgnore HoldAction = iota
	// HoldDropAndLift means the block is ended by a lift (cluster lift, noted
	// local lift, or a prior local release); drop the cluster record and lift
	// the incident in the local engine.
	HoldDropAndLift
	// HoldDropAndForget means the block is ended by a client erasure; drop the
	// cluster record and forget the client in the local engine if this incident
	// is currently running.
	HoldDropAndForget
	// HoldStored means the block is now held in State.
	HoldStored
)

// HoldOptions supplies the external predicates needed by State.Hold.
type HoldOptions struct {
	// Lifted reports whether the cluster already holds a lift for incident.
	Lifted func(incident string) bool
	// LiftNoted reports whether a local lift is already noted in the outbox.
	LiftNoted func(incident string) bool
	// TryLiftReleased attempts to note a lift for a foreign block covered by a
	// prior local release on this node. Returning false leaves the block held.
	TryLiftReleased func(b *Block) bool
}

// HoldDecision is the outcome of State.Hold.
type HoldDecision struct {
	Action     HoldAction
	Block      *Block
	NewForeign bool // true when HoldStored for a previously unseen foreign block
}

// StartOptions supplies external predicates needed to select the next held
// block to start for a client.
type StartOptions struct {
	LiftNoted    func(incident string) bool
	HasException func(addr netip.Addr, source string, now time.Time) bool
}

// ReconcileOptions provides the inputs for one reconciliation round.
type ReconcileOptions struct {
	NodeName         string
	ObserveMode      bool
	LiftsWaiting     bool
	LiftNoted        func(incident string) bool
	HasAnyExceptions bool
	HasException     func(addr netip.Addr, source string, now time.Time) bool
	Running          []RunningBlock
}

// PublishCandidate is a locally decided running block ready to be published to
// the cluster. On a successful publish, the caller records Block via State.Put.
type PublishCandidate struct {
	Block  *Block
	Record contract.IncidentBlock
}

// ReconcilePlan is the set of side effects computed by State.Reconcile.
type ReconcilePlan struct {
	ForgetKeys    []Key
	LiftIncidents []string
	DropIncidents []string
	Publish       []PublishCandidate
	StartClients  []Key
}

// State holds the in-memory cluster block rules state for a single node.
//
// Concurrency model:
//   - IncidentKnown, MaxBlocks, and SetMaxBlocks are safe for concurrent use
//     without any external lock.
//   - Erasure methods (NoteErased, NoteErasedRecord, ErasedBefore, PruneErased,
//     HasErasures) use an internal mutex separate from the caller's main lock,
//     so ShouldRefuse can be called from a cluster store write callback without
//     deadlocking against callers that hold the main lock.
//   - All other methods must be serialized by the caller.
type State struct {
	clock      func() time.Time
	held       map[string]*Block
	clients    map[Key]map[string]bool
	lifted     map[string]time.Time
	released   map[Key]time.Time
	read       bool
	waiting    uint64
	maxPlusOne atomic.Int64
	numbers    sync.Map

	emu    sync.Mutex
	erased map[Key]Erasure
	pruned time.Time
}

// New creates a new State using now as its clock (defaults to time.Now if nil).
func New(now func() time.Time) *State {
	return &State{
		clock:    now,
		held:     map[string]*Block{},
		clients:  map[Key]map[string]bool{},
		lifted:   map[string]time.Time{},
		released: map[Key]time.Time{},
		erased:   map[Key]Erasure{},
	}
}

// Reset clears all held blocks, lifts, releases, known numbers, and erasures.
// The configured clock and MaxBlocks cap are preserved.
func (s *State) Reset() {
	s.held = map[string]*Block{}
	s.clients = map[Key]map[string]bool{}
	s.lifted = map[string]time.Time{}
	s.released = map[Key]time.Time{}
	s.read = false
	s.waiting = 0
	s.numbers.Clear()
	s.emu.Lock()
	s.erased = map[Key]Erasure{}
	s.pruned = time.Time{}
	s.emu.Unlock()
}

// Now returns the current time from the configured clock (or time.Now).
func (s *State) Now() time.Time {
	if s.clock != nil {
		return s.clock()
	}
	return time.Now()
}

// SetMaxBlocks configures the cap on held running blocks before new local
// blocks wait for a later round. Passing 0 holds back all publishes.
func (s *State) SetMaxBlocks(n int64) {
	if n < 0 {
		n = 0
	}
	s.maxPlusOne.Store(n + 1)
}

// MaxBlocks returns the configured cap on held running blocks.
func (s *State) MaxBlocks() int64 {
	if v := s.maxPlusOne.Load(); v > 0 {
		return v - 1
	}
	return DefaultMaxBlocks
}

// Read reports whether initial cluster state has been loaded into State.
func (s *State) Read() bool { return s.read }

// MarkRead records that initial cluster state has been loaded.
func (s *State) MarkRead() { s.read = true }

// Waiting returns how many times a locally decided block had to wait for a
// later round due to BlocksPerTick or MaxBlocks.
func (s *State) Waiting() uint64 { return s.waiting }

// IncidentKnown reports whether incident is currently held or lifted in memory.
// Safe to call concurrently from the request path without locking.
func (s *State) IncidentKnown(incident string) bool {
	_, ok := s.numbers.Load(incident)
	return ok
}

// Put stores b in the held set and indexes it by client and incident number.
func (s *State) Put(b *Block) {
	if s.held == nil {
		s.held = map[string]*Block{}
	}
	if s.clients == nil {
		s.clients = map[Key]map[string]bool{}
	}
	s.held[b.Incident] = b
	s.numbers.Store(b.Incident, struct{}{})
	if s.clients[b.Key] == nil {
		s.clients[b.Key] = map[string]bool{}
	}
	s.clients[b.Key][b.Incident] = true
}

// Remove deletes incident from the held set and returns the removed block (or
// nil if it was not held). The incident number stays in numbers if it is still
// present in the lifted set.
func (s *State) Remove(incident string) *Block {
	b := s.held[incident]
	if b == nil {
		return nil
	}
	delete(s.held, incident)
	if _, lifted := s.lifted[incident]; !lifted {
		s.numbers.Delete(incident)
	}
	delete(s.clients[b.Key], incident)
	if len(s.clients[b.Key]) == 0 {
		delete(s.clients, b.Key)
	}
	return b
}

// Held returns the held block for incident, or nil.
func (s *State) Held(incident string) *Block {
	return s.held[incident]
}

// HeldCount returns how many blocks are currently held.
func (s *State) HeldCount() int {
	return len(s.held)
}

// Holds reports whether incident is held, not expired at s.Now(), and not
// locally noted as lifted.
func (s *State) Holds(incident string, liftNoted func(string) bool) bool {
	b := s.held[incident]
	return b != nil && b.Until.After(s.Now()) && (liftNoted == nil || !liftNoted(incident))
}

// BlockClient returns the client IP of a held block for incident.
func (s *State) BlockClient(incident string) (netip.Addr, bool) {
	if b := s.held[incident]; b != nil {
		return b.Key.Addr(), true
	}
	return netip.Addr{}, false
}

// BlockNode returns the deciding node's name and whether it is this node for a
// held block matching key and incident.
func (s *State) BlockNode(key Key, incident string) (name string, self, ok bool) {
	b := s.held[incident]
	if b == nil || b.Key != key || b.Node == "" {
		return "", false, false
	}
	return b.Node, b.Self, true
}

// NoteLift records that incident is lifted until the given time.
func (s *State) NoteLift(incident string, until time.Time) {
	if s.lifted == nil {
		s.lifted = map[string]time.Time{}
	}
	s.lifted[incident] = until
	s.numbers.Store(incident, struct{}{})
}

// NoteLiftRecord records a lift using the record's expiry (falling back to
// s.Now()+LiftKeep when the record has no expiry).
func (s *State) NoteLiftRecord(incident string, rec *contract.Record) {
	s.NoteLift(incident, RecordLiftExpires(rec, s.Now()))
}

// IsLifted reports whether incident is in the in-memory lifted set.
func (s *State) IsLifted(incident string) bool {
	_, ok := s.lifted[incident]
	return ok
}

// NoteReleased records that key was released on this node at s.Now().
func (s *State) NoteReleased(key Key) {
	s.NoteReleasedAt(key, s.Now())
}

// NoteReleasedAt records that key was released on this node at now, pruning
// entries at least ReleaseKeep old and evicting the oldest entries if the
// table exceeds ReleasesMax.
func (s *State) NoteReleasedAt(key Key, now time.Time) {
	if s.released == nil {
		s.released = map[Key]time.Time{}
	}
	for k, at := range s.released {
		if now.Sub(at) >= ReleaseKeep {
			delete(s.released, k)
		}
	}
	s.released[key] = now
	for len(s.released) > ReleasesMax {
		var oldest Key
		first := true
		for k, at := range s.released {
			if first || at.Before(s.released[oldest]) {
				oldest, first = k, false
			}
		}
		delete(s.released, oldest)
	}
}

// ReleasedBefore reports whether key was released on this node within
// ReleaseKeep of s.Now() and since lies in a whole second strictly before the
// release second.
func (s *State) ReleasedBefore(key Key, since time.Time) bool {
	return s.ReleasedBeforeAt(key, since, s.Now())
}

// ReleasedBeforeAt is ReleasedBefore evaluated at an explicit now.
func (s *State) ReleasedBeforeAt(key Key, since, now time.Time) bool {
	at, ok := s.released[key]
	return ok && now.Sub(at) < ReleaseKeep && since.Truncate(time.Second).Before(at.Truncate(time.Second))
}

// ReleasedCount returns how many client releases are currently remembered.
func (s *State) ReleasedCount() int {
	return len(s.released)
}

// NoteErased records an erasure for key at timestamp at with record expiry
// until, keeping the newest at timestamp. Safe for concurrent use.
func (s *State) NoteErased(key Key, at, until time.Time) {
	s.emu.Lock()
	if s.erased == nil {
		s.erased = map[Key]Erasure{}
	}
	if cur, ok := s.erased[key]; !ok || at.After(cur.At) {
		s.erased[key] = Erasure{At: at, Until: until}
	}
	s.emu.Unlock()
}

// NoteErasedRecord extracts the client key and timestamps from an erasure
// record and stores it via NoteErased. Safe for concurrent use.
func (s *State) NoteErasedRecord(ip netip.Addr, rec *contract.Record) (Key, bool) {
	key, _ := KeyOf(ip)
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

// PruneErased drops expired erasure entries at most once per ErasurePruneInterval.
// Safe for concurrent use.
func (s *State) PruneErased(now time.Time) {
	s.emu.Lock()
	defer s.emu.Unlock()
	if now.Sub(s.pruned) < ErasurePruneInterval {
		return
	}
	s.pruned = now
	for key, e := range s.erased {
		if !e.Until.IsZero() && !e.Until.After(now) {
			delete(s.erased, key)
		}
	}
}

// HasErasures reports whether any erasure entries are currently tracked.
// Safe for concurrent use.
func (s *State) HasErasures() bool {
	s.emu.Lock()
	n := len(s.erased)
	s.emu.Unlock()
	return n > 0
}

// ShouldRefuse reports whether an incoming incident_blocks record must be
// refused by the cluster store because it is already lifted or covered by an
// erasure. Safe to call without the caller's main lock.
func (s *State) ShouldRefuse(rec *contract.Record, selfOrigin string, isLifted func(incident string) bool) bool {
	b, ok := DecodeBlockRecord(rec, selfOrigin)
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
	b, ok := DecodeBlockRecord(rec, selfOrigin)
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
		if !b.Until.After(now) || (opts.LiftNoted != nil && opts.LiftNoted(incident)) || IsExcepted(key, b.Scenario, b.Self, opts.HasException, now) {
			continue
		}
		if next == nil || b.Until.After(next.Until) || (b.Until.Equal(next.Until) && incident < next.Incident) {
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
func (s *State) ClientIncidents(key Key, activeIncident string) []string {
	var out []string
	if activeIncident != "" {
		out = append(out, activeIncident)
	}
	for incident := range s.clients[key] {
		if activeIncident == "" || incident != activeIncident {
			out = append(out, incident)
		}
	}
	sort.Strings(out)
	return out
}

// ResolveIncidentKey determines the client key of an incident from the local
// engine key, the held cluster block, or the stored IP fallback.
func (s *State) ResolveIncidentKey(incident string, engineKey Key, engineOK bool, storedIP string) (Key, bool) {
	if engineOK {
		return engineKey, true
	}
	if b := s.held[incident]; b != nil {
		return b.Key, true
	}
	if ip, err := netip.ParseAddr(storedIP); err == nil {
		key, _ := KeyOf(ip)
		return key, key.IsValid()
	}
	return Key{}, false
}

// PruneExpired removes expired held blocks and expired lifts at now.
func (s *State) PruneExpired(now time.Time) {
	for incident, b := range s.held {
		if !b.Until.After(now) {
			s.Remove(incident)
		}
	}
	for incident, until := range s.lifted {
		if !until.After(now) {
			delete(s.lifted, incident)
			if s.held[incident] == nil {
				s.numbers.Delete(incident)
			}
		}
	}
}

// Reconcile runs one reconciliation round at s.Now(): it prunes expired
// erasures, held blocks, and lifts, classifies every running local block into
// forget/lift/drop/publish actions, and collects clients that hold a block but
// have none running.
func (s *State) Reconcile(opts ReconcileOptions) ReconcilePlan {
	now := s.Now()
	s.PruneErased(now)
	erasures := s.HasErasures()
	s.PruneExpired(now)

	var plan ReconcilePlan
	runs := make(map[Key]bool, len(opts.Running))
	sent, room := 0, int(s.MaxBlocks())-len(s.held)

	for _, rb := range opts.Running {
		if erasures && s.ErasedBefore(rb.Key, rb.Since) {
			plan.ForgetKeys = append(plan.ForgetKeys, rb.Key)
			continue
		}
		if _, lifted := s.lifted[rb.Incident]; lifted || (opts.LiftsWaiting && opts.LiftNoted != nil && opts.LiftNoted(rb.Incident)) {
			plan.LiftIncidents = append(plan.LiftIncidents, rb.Incident)
			continue
		}
		held := s.held[rb.Incident]
		if held != nil && held.Key == rb.Key && opts.HasAnyExceptions && IsExcepted(rb.Key, rb.Scenario, !rb.Taken, opts.HasException, now) {
			plan.DropIncidents = append(plan.DropIncidents, rb.Incident)
			continue
		}
		if rb.Taken {
			if held == nil || held.Key != rb.Key {
				plan.DropIncidents = append(plan.DropIncidents, rb.Incident)
				continue
			}
			runs[rb.Key] = true
			continue
		}
		runs[rb.Key] = true
		if rb.Incident == "" || held != nil {
			continue
		}
		if sent >= BlocksPerTick || sent >= room {
			s.waiting++
			continue
		}
		until := rb.Until.UTC().Truncate(time.Second)
		if !until.After(now) {
			continue
		}
		bits := rb.Bits
		if bits == 0 {
			bits = rb.Key.Bits()
		}
		b := &Block{
			Key:      rb.Key,
			Bits:     bits,
			Scenario: rb.Scenario,
			Since:    rb.Since,
			Until:    until,
			Level:    rb.Level,
			Incident: rb.Incident,
			EventID:  rb.EventID,
			NetClass: rb.NetClass,
			Duration: rb.Duration,
			Node:     opts.NodeName,
			Self:     true,
		}
		rec := contract.IncidentBlock{
			Client:    rb.Key.Addr().String(),
			Bits:      bits,
			Scope:     contract.ScopeGateway,
			Source:    BlockSource(rb.Scenario),
			Level:     rb.Level,
			Since:     contract.TimeText(rb.Since),
			Until:     contract.TimeText(until),
			DurationS: max(int(rb.Duration/time.Second), 1),
			EventID:   rb.EventID,
			NetClass:  rb.NetClass,
			Node:      opts.NodeName,
		}
		sent++
		plan.Publish = append(plan.Publish, PublishCandidate{Block: b, Record: rec})
	}

	if !opts.ObserveMode {
		for key := range s.clients {
			if !runs[key] {
				plan.StartClients = append(plan.StartClients, key)
			}
		}
	}
	return plan
}

// KeyOf returns the client key of addr (IPv4 /32 or IPv6 /64) and its prefix
// length.
func KeyOf(addr netip.Addr) (Key, int) {
	addr = addr.Unmap()
	if !addr.IsValid() {
		return Key{}, 0
	}
	if addr.Is4() {
		return netip.PrefixFrom(addr, 32), 32
	}
	p, _ := addr.WithZone("").Prefix(64)
	return p, 64
}

// ParseClientKey parses the client key of a block record (IPv4 address or the
// first address of an IPv6 /64) and checks that it matches bits.
func ParseClientKey(s string, bits int) (Key, bool) {
	a, err := netip.ParseAddr(s)
	if err != nil {
		return Key{}, false
	}
	k, b := KeyOf(a)
	return k, k.IsValid() && b == bits && k.Addr() == a.Unmap()
}

// BlockSource returns the decision source string for a block's scenario field.
func BlockSource(scenario string) string {
	if strings.HasPrefix(scenario, AgentSource) || scenario == DashboardSource {
		return scenario
	}
	return "behaviour:" + scenario
}

// IsExcepted reports whether an operator exception covers the block source for
// key at now. A manual dashboard block decided by this node itself runs even
// under an exception.
func IsExcepted(key Key, scenario string, own bool, hasException func(addr netip.Addr, source string, now time.Time) bool, now time.Time) bool {
	if hasException == nil || (own && scenario == DashboardSource) {
		return false
	}
	addr := key.Addr()
	return hasException(addr, "behaviour", now) || hasException(addr, BlockSource(scenario), now)
}

// DecodeBlockRecord decodes an incident_blocks cluster record into a Block.
func DecodeBlockRecord(rec *contract.Record, selfOrigin string) (*Block, bool) {
	if rec == nil || rec.Class != contract.ClassIncidentBlocks {
		return nil, false
	}
	b, err := contract.DecodeIncidentBlock(rec)
	if err != nil {
		return nil, false
	}
	key, ok := ParseClientKey(b.Client, b.Bits)
	until, err := time.Parse(time.RFC3339, b.Until)
	since, err2 := time.Parse(time.RFC3339, b.Since)
	if !ok || err != nil || err2 != nil {
		return nil, false
	}
	self := rec.Origin == selfOrigin
	return &Block{
		Key:      key,
		Bits:     b.Bits,
		Scenario: strings.TrimPrefix(b.Source, "behaviour:"),
		Since:    since,
		Until:    until,
		Level:    b.Level,
		Incident: rec.ID,
		EventID:  b.EventID,
		NetClass: b.NetClass,
		Duration: time.Duration(b.DurationS) * time.Second,
		Node:     b.Node,
		Self:     self,
	}, true
}

// ValidLiftID reports whether id is accepted as a record ID of class lifts.
func ValidLiftID(id string) bool {
	_, err := contract.DecodeIncidentLift(&contract.Record{
		Class:   contract.ClassLifts,
		ID:      id,
		Expires: "-",
		Data:    base64.StdEncoding.EncodeToString([]byte(`{"node":""}`)),
	})
	return err == nil
}

// LiftExpires returns the expiry timestamp for a lift created at at.
func LiftExpires(at time.Time) time.Time {
	return at.Add(LiftKeep)
}

// RecordLiftExpires returns the lift record's expiry, or now+LiftKeep if the
// record carries no expiry.
func RecordLiftExpires(rec *contract.Record, now time.Time) time.Time {
	if rec != nil {
		if until, ok := rec.ExpiresAt(); ok {
			return until
		}
	}
	return now.Add(LiftKeep)
}

// HashedBlocks returns the incident IDs of non-expired incident_blocks records
// at now, along with the earliest expiry time among them (zero if none).
func HashedBlocks(recs []*contract.Record, selfOrigin string, now time.Time) (incidents []string, ends time.Time) {
	for _, rec := range recs {
		b, ok := DecodeBlockRecord(rec, selfOrigin)
		if !ok || !b.Until.After(now) {
			continue
		}
		if ends.IsZero() || b.Until.Before(ends) {
			ends = b.Until
		}
		incidents = append(incidents, b.Incident)
	}
	return incidents, ends
}

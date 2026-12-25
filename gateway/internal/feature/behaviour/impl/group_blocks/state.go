package group_blocks

import (
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	contract "github.com/deutschland-schild/schild/contract/cluster"
	"github.com/deutschland-schild/schild/contract/decisions"
	"github.com/deutschland-schild/schild/contract/netclass"
	"github.com/deutschland-schild/schild/gateway/internal/feature/behaviour"
)

const (
	// blocksPerTick bounds how many locally decided blocks leave a node per round.
	blocksPerTick = 50
	// LiftsPerTick bounds how many locally noted lifts leave a node per round.
	LiftsPerTick = 50
	// StartsPerTick bounds how many held blocks a round starts for clients that
	// have none: a full block table evicts one block for each it takes, so a
	// round must not turn that into unbounded work.
	StartsPerTick = 200
	// defaultMaxBlocks is the default cap of held running blocks above which a
	// node holds back publishing further blocks (contracts/cluster.md section 13).
	defaultMaxBlocks = 20000
	// liftKeep is how long a lift record stays: as long as any prior block
	// could still run.
	liftKeep = contract.MaxBlockS*time.Second + time.Hour
	// releaseKeep is how long a node remembers that a client was released on it.
	releaseKeep = 24 * time.Hour
	// releasesMax bounds how many client releases are remembered in memory.
	releasesMax = 4096
	// erasurePruneInterval is how often expired erasures are pruned.
	erasurePruneInterval = time.Minute
)

// Key is the client key used for blocks: IPv4 /32 or IPv6 /64.
type Key = netip.Prefix

// Block is a single cluster block record held by a node.
type Block struct {
	Key      Key
	Bits     int
	Source   decisions.Source
	Since    time.Time
	Until    time.Time
	Level    int
	Incident decisions.Incident
	EventID  string
	NetClass netclass.Class
	Duration time.Duration
	// Node is the name of the node that decided the block; Self reports
	// whether that node is this node.
	Node string
	Self bool
}

// erasure records when the cluster erased a client and until when the erasure
// record is retained.
type erasure struct {
	At    time.Time
	Until time.Time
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
	Lifted func(incident decisions.Incident) bool
	// LiftNoted reports whether a local lift is already noted in the outbox.
	LiftNoted func(incident decisions.Incident) bool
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
	LiftNoted    func(incident decisions.Incident) bool
	HasException func(addr netip.Addr, source decisions.Source, now time.Time) bool
}

// ReconcileOptions provides the inputs for one reconciliation round.
type ReconcileOptions struct {
	NodeName         string
	ObserveMode      bool
	LiftsWaiting     bool
	LiftNoted        func(incident decisions.Incident) bool
	HasAnyExceptions bool
	HasException     func(addr netip.Addr, source decisions.Source, now time.Time) bool
	Running          []behaviour.Block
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
	LiftIncidents []decisions.Incident
	DropIncidents []decisions.Incident
	Publish       []PublishCandidate
	StartClients  []Key
}

// State holds the in-memory cluster block rules state for a single node.
//
// Concurrency model:
//   - IncidentKnown, maxBlocks, and SetMaxBlocks are safe for concurrent use
//     without any external lock.
//   - Erasure methods (NoteErased, NoteErasedRecord, ErasedBefore, pruneErased,
//     hasErasures) use an internal mutex separate from the caller's main lock,
//     so ShouldRefuse can be called from a cluster store write callback without
//     deadlocking against callers that hold the main lock.
//   - All other methods must be serialized by the caller.
type State struct {
	clock      func() time.Time
	held       map[decisions.Incident]*Block
	clients    map[Key]map[decisions.Incident]bool
	lifted     map[decisions.Incident]time.Time
	released   map[Key]time.Time
	read       bool
	waiting    uint64
	maxPlusOne atomic.Int64
	numbers    sync.Map

	emu    sync.Mutex
	erased map[Key]erasure
	pruned time.Time
}

// newState creates a new State using now as its clock (defaults to time.Now if nil).
func newState(now func() time.Time) *State {
	return &State{
		clock:    now,
		held:     map[decisions.Incident]*Block{},
		clients:  map[Key]map[decisions.Incident]bool{},
		lifted:   map[decisions.Incident]time.Time{},
		released: map[Key]time.Time{},
		erased:   map[Key]erasure{},
	}
}

// Reset clears all held blocks, lifts, releases, known numbers, and erasures.
// The configured clock and maxBlocks cap are preserved.
func (s *State) Reset() {
	s.held = map[decisions.Incident]*Block{}
	s.clients = map[Key]map[decisions.Incident]bool{}
	s.lifted = map[decisions.Incident]time.Time{}
	s.released = map[Key]time.Time{}
	s.read = false
	s.waiting = 0
	s.numbers.Clear()
	s.emu.Lock()
	s.erased = map[Key]erasure{}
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

// maxBlocks returns the configured cap on held running blocks.
func (s *State) maxBlocks() int64 {
	if v := s.maxPlusOne.Load(); v > 0 {
		return v - 1
	}
	return defaultMaxBlocks
}

// Read reports whether initial cluster state has been loaded into State.
func (s *State) Read() bool { return s.read }

// MarkRead records that initial cluster state has been loaded.
func (s *State) MarkRead() { s.read = true }

// Waiting returns how many times a locally decided block had to wait for a
// later round due to blocksPerTick or maxBlocks.
func (s *State) Waiting() uint64 { return s.waiting }

// IncidentKnown reports whether incident is currently held or lifted in memory.
// Safe to call concurrently from the request path without locking.
func (s *State) IncidentKnown(incident decisions.Incident) bool {
	_, ok := s.numbers.Load(incident)
	return ok
}

// Put stores b in the held set and indexes it by client and incident number.
func (s *State) Put(b *Block) {
	if s.held == nil {
		s.held = map[decisions.Incident]*Block{}
	}
	if s.clients == nil {
		s.clients = map[Key]map[decisions.Incident]bool{}
	}
	s.held[b.Incident] = b
	s.numbers.Store(b.Incident, struct{}{})
	if s.clients[b.Key] == nil {
		s.clients[b.Key] = map[decisions.Incident]bool{}
	}
	s.clients[b.Key][b.Incident] = true
}

// Remove deletes incident from the held set and returns the removed block (or
// nil if it was not held). The incident number stays in numbers if it is still
// present in the lifted set.
func (s *State) Remove(incident decisions.Incident) *Block {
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
func (s *State) Held(incident decisions.Incident) *Block {
	return s.held[incident]
}

// HeldCount returns how many blocks are currently held.
func (s *State) HeldCount() int {
	return len(s.held)
}

// Holds reports whether incident is held, not expired at s.Now(), and not
// locally noted as lifted.
func (s *State) Holds(incident decisions.Incident, liftNoted func(decisions.Incident) bool) bool {
	b := s.held[incident]
	return b != nil && b.Until.After(s.Now()) && (liftNoted == nil || !liftNoted(incident))
}

// BlockClient returns the client IP of a held block for incident.
func (s *State) BlockClient(incident decisions.Incident) (netip.Addr, bool) {
	if b := s.held[incident]; b != nil {
		return b.Key.Addr(), true
	}
	return netip.Addr{}, false
}

// BlockNode returns the deciding node's name and whether it is this node for a
// held block matching key and incident.
func (s *State) BlockNode(key Key, incident decisions.Incident) (name string, self, ok bool) {
	b := s.held[incident]
	if b == nil || b.Key != key || b.Node == "" {
		return "", false, false
	}
	return b.Node, b.Self, true
}

// NoteLift records that incident is lifted until the given time.
func (s *State) NoteLift(incident decisions.Incident, until time.Time) {
	if s.lifted == nil {
		s.lifted = map[decisions.Incident]time.Time{}
	}
	s.lifted[incident] = until
	s.numbers.Store(incident, struct{}{})
}

// NoteLiftRecord records a lift using the record's expiry (falling back to
// s.Now()+liftKeep when the record has no expiry).
func (s *State) NoteLiftRecord(rec *contract.Record) {
	incident := decisions.IncidentOfRecord(rec.ID)
	s.NoteLift(incident, recordLiftExpires(rec, s.Now()))
}

// IsLifted reports whether incident is in the in-memory lifted set.
func (s *State) IsLifted(incident decisions.Incident) bool {
	_, ok := s.lifted[incident]
	return ok
}

// NoteReleased records that key was released on this node at s.Now().
func (s *State) NoteReleased(key Key) {
	s.NoteReleasedAt(key, s.Now())
}

// NoteReleasedAt records that key was released on this node at now, pruning
// entries at least releaseKeep old and evicting the oldest entries if the
// table exceeds releasesMax.
func (s *State) NoteReleasedAt(key Key, now time.Time) {
	if s.released == nil {
		s.released = map[Key]time.Time{}
	}
	s.pruneReleases(now)
	s.released[key] = now
	for len(s.released) > releasesMax {
		s.evictOldestRelease()
	}
}

// pruneReleases drops release entries at least releaseKeep old at now.
func (s *State) pruneReleases(now time.Time) {
	for k, at := range s.released {
		if now.Sub(at) >= releaseKeep {
			delete(s.released, k)
		}
	}
}

// evictOldestRelease deletes the release entry with the earliest timestamp.
func (s *State) evictOldestRelease() {
	var oldest Key
	first := true
	for k, at := range s.released {
		if first || at.Before(s.released[oldest]) {
			oldest, first = k, false
		}
	}
	delete(s.released, oldest)
}

// ReleasedBeforeAt reports whether key was released on this node within
// releaseKeep of now and since lies in a whole second strictly before the
// release second.
func (s *State) ReleasedBeforeAt(key Key, since, now time.Time) bool {
	at, ok := s.released[key]
	return ok && now.Sub(at) < releaseKeep && since.Truncate(time.Second).Before(at.Truncate(time.Second))
}

// ReleasedCount returns how many client releases are currently remembered.
func (s *State) ReleasedCount() int {
	return len(s.released)
}

// pruneExpired removes expired held blocks and expired lifts at now.
func (s *State) pruneExpired(now time.Time) {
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

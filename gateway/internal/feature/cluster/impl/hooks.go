//go:build !release

package impl

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	contract "github.com/deutschland-schild/schild/contract/cluster"
	"github.com/deutschland-schild/schild/contract/decisions"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	group "github.com/deutschland-schild/schild/gateway/internal/feature/cluster"
	"github.com/deutschland-schild/schild/gateway/internal/feature/cluster/config"
	"github.com/deutschland-schild/schild/gateway/internal/feature/cluster/impl/mesh"
)

// What the tests look at and hold up in the group. A release build has none of it
// (data_hooks.go says why).

// SharedRounds counts the rounds of the loop of the shared things that
// worked (shared.go syncShared).
func (s *ClusterState) SharedRounds() int64 { return s.sharedRounds.Load() }

// StateHashesComputed counts how often the fingerprint of the state was
// computed anew (fingerprint.go stateHashes).
func (s *ClusterState) StateHashesComputed() int64 { return s.stateWatch.computed.Load() }

// StateHashes are the hashes of this node's state right now.
func (s *ClusterState) StateHashes() map[string]string {
	return s.stateHashes(context.Background(), time.Now())
}

// SharedGenericIDs are the keys of the store this gateway shares without
// registration.
func (s *ClusterState) SharedGenericIDs() []string {
	s.sharedMu.Lock()
	defer s.sharedMu.Unlock()
	var out []string
	for id := range s.sharedGeneric {
		out = append(out, id)
	}
	return out
}

// HoldRuleExceptionSync stops the sync of the shared things of this gateway:
// what is set on it stays on it, and it takes nothing from the group. The
// release hands its rule exceptions to the group first and takes what the
// group holds after that. Two gateways held at once and released one after
// the other have both committed and both published before either hears of
// the other.
func (s *ClusterState) HoldRuleExceptionSync() (release func()) {
	s.sharedMu.Lock()
	return func() {
		for _, t := range s.shared {
			if t.id == "rule_exceptions_v3" {
				s.syncThing(context.Background(), t, true)
			}
		}
		s.sharedMu.Unlock()
	}
}

// DataAsks is how many questions this node asked the members for events,
// incidents and requests since its start (data.go).
func (s *ClusterState) DataAsks() int64 {
	if s.groupData == nil {
		return 0
	}
	return s.groupData.asks.Load()
}

// StartAsBuildBefore makes every node started from now on speak as the
// build before this one did (no heads, requests as JSON), and returns how
// to undo it.
func StartAsBuildBefore() (undo func()) {
	startAsBuildBefore = true
	return func() { startAsBuildBefore = false }
}

// GroupConfigVersion is the config version a node tells its group (tests).
var GroupConfigVersion = groupConfigVersion

// ErasedAt is when an address was erased in the group, as far as this node knows.
func (s *ClusterState) ErasedAt(client netip.Addr) (at time.Time, erased bool) {
	return s.erased.at(client)
}

// RequestsMissed counts requests of other nodes that were gone from their
// log before this node asked (tests).
func (s *ClusterState) RequestsMissed() uint64 {
	if s.groupData == nil {
		return 0
	}
	return s.groupData.requestsMissed.Load()
}

// ReplaceExchange puts another exchange in for the one with its name (tests).
func (s *ClusterState) ReplaceExchange(replacement group.GroupExchange) {
	connected := *s.connected.Load()
	connected.exchanges = slices.Clone(connected.exchanges)
	for i, exchange := range connected.exchanges {
		if exchange.Name == replacement.Name {
			connected.exchanges[i] = replacement
		}
	}
	s.connected.Store(&connected)
}

// CleanVitals bounds the vitals another node told (status.go).
var CleanVitals = cleanVitals

// SetRequestsLog makes the log of served requests in memory n entries long
// for nodes started afterwards, and returns how to undo it (tests).
func SetRequestsLog(n int) (undo func()) {
	old := requestsLog
	requestsLog = n
	return func() { requestsLog = old }
}

// RunExchangeRound runs the round of an exchange now, as its loop does.
func (s *ClusterState) RunExchangeRound(ctx context.Context, name string) { s.exchangeRound(ctx, name) }

// SetFirstSyncWait shortens how long a node that reaches no member waits
// before it serves with the state it has, and returns how to undo it.
func SetFirstSyncWait(d time.Duration) (undo func()) {
	old := firstSyncWaitNS.Swap(int64(d))
	return func() { firstSyncWaitNS.Store(old) }
}

// SetFirstSyncWait overrides firstSyncWait for this node alone (parallel tests).
func (s *ClusterState) SetFirstSyncWait(d time.Duration) { s.firstSyncWaitNS.Store(int64(d)) }

// WaitInStep blocks until the node may act for its group on its own
// (cluster_state.go).
func (s *ClusterState) WaitInStep(ctx context.Context) error { return s.waitInStep(ctx) }

// SetClocks makes the node see these clock differences to the gateways it
// reaches, instead of what they tell (tests).
func (s *ClusterState) SetClocks(f func() []time.Duration) { s.testClocks.Store(&f) }

// ClockOdd is the rule by which a node knows its clock is the odd one.
var ClockOdd = clockOdd

// WarmDone and WarmFailed report on the handover of the running counts.
func (s *ClusterState) WarmDone() bool { return s.warmDone.Load() }

func (s *ClusterState) WarmFailed() bool { return s.warmFailed.Load() }

// SetStateDiffTimes shortens from when a difference of the state hashes is
// shown and repaired, and returns how to undo it.
func SetStateDiffTimes(shown, repair, every time.Duration) (undo func()) {
	a, b, c := stateDiffShown, stateDiffRepair, stateRepairEvery
	stateDiffShown, stateDiffRepair, stateRepairEvery = shown, repair, every
	return func() { stateDiffShown, stateDiffRepair, stateRepairEvery = a, b, c }
}

// BreakSharedKey stores a value under a key of the store and notes it as in
// step with the group, as a node would hold it that did not apply a change
// of another node.
func (s *ClusterState) BreakSharedKey(ctx context.Context, key string, v []byte) error {
	s.sharedMu.Lock()
	defer s.sharedMu.Unlock()
	if err := s.store.Put(ctx, key, v); err != nil {
		return err
	}
	t := s.genericThing(key)
	entries, err := t.codec.split(v)
	if err != nil {
		return err
	}
	marks := s.marksOf(t)
	base := s.sharedBase[t.key()]
	for k := range marks {
		s.dropMark(t, k)
	}
	for k, e := range entries {
		marks[k], base[k] = sum(e), sum(e)
	}
	s.saveMarks(t)
	return nil
}

// StateRepairs counts the repairs of the state that ran.
func (s *ClusterState) StateRepairs() int64 { return s.stateWatch.repairs.Load() }

// StateDiffers reports whether the overview names a state that differs.
func (s *ClusterState) StateDiffers() bool { return s.stateDiffers(time.Now()) }

// PerNodeTables are the tables of schild.db that stay on one node, with
// their reasons (per_node.go).
func PerNodeTables() map[string]string { return perNodeTables }

// SharedThingIDs returns the things registered by hand, per class.
func (s *ClusterState) SharedThingIDs() map[string][]string {
	out := map[string][]string{}
	for _, t := range s.sharedThings() {
		out[t.class] = append(out[t.class], t.id)
	}
	return out
}

// SharesStoreKey reports whether a build that names no thing of its own takes a
// key the group holds for one of the store.
func (s *ClusterState) SharesStoreKey(id string) bool {
	bare := &ClusterState{node: s.node, core: s.core, store: s.store}
	bare.genericSeed()
	bare.addGenericKey(id)
	return bare.sharedGeneric[id]
}

// SetBeforeMesh runs f right before the mesh of a node starts (startCluster),
// and returns how to undo it. Not safe while a node starts.
func SetBeforeMesh(f func(*ClusterState)) (undo func()) {
	old := testBeforeMesh
	testBeforeMesh = f
	return func() { testBeforeMesh = old }
}

// SetWarmRetry sets the retry interval after a failed warm handover and returns
// how to undo it.
func SetWarmRetry(d time.Duration) (undo func()) {
	old := warmRetryNS.Swap(int64(d))
	return func() { warmRetryNS.Store(old) }
}

// HashedBlocks are the incident numbers the hash of blocks covers now.
func (s *ClusterState) HashedBlocks() []decisions.Incident {
	out, _ := s.connected.Load().blocks.GroupBlocks(time.Now())
	slices.SortFunc(out, decisions.Incident.Compare)
	return out
}

// BeforeSharedWrite sets what runs before the sync of this gateway writes a
// thing it put together from the value it read and the entries of other
// nodes; thing is "class/id". A field of the gateway, so a test that sets
// it may run in parallel.
func (s *ClusterState) BeforeSharedWrite(f func(thing string)) {
	s.sharedMu.Lock()
	defer s.sharedMu.Unlock()
	s.sharedBeforeWrite = f
}

// SharedThingOrder returns the things with a name in the order of the first sync.
func (s *ClusterState) SharedThingOrder() (keys []string) {
	for _, t := range s.sharedThings() {
		keys = append(keys, t.key())
	}
	return keys
}

// Node is its node.
func (s *ClusterState) Node() *mesh.Node { return s.node }

// OnSharedKey adds a module that follows a key (tests).
func (s *ClusterState) OnSharedKey(key string, reload func(ctx context.Context, v []byte)) {
	connected := *s.connected.Load()
	connected.followedKeys = append(slices.Clip(connected.followedKeys), group.FollowedKey{Key: key, Follow: reload})
	s.connected.Store(&connected)
}

// NoteSharedEntry notes an entry of a key of the store as changed by another
// node, the way the handler of a record does, without a record: what a
// record leaves behind that lost against a later one before the loop of the
// shared things came to it.
func (s *ClusterState) NoteSharedEntry(key, entry string, v []byte) {
	t := s.genericThing(key)
	s.sharedMu.Lock()
	defer s.sharedMu.Unlock()
	if s.sharedPending[t.key()] == nil {
		s.sharedPending[t.key()] = map[string]pendingEntry{}
	}
	s.sharedPending[t.key()][entry] = pendingEntry{v: v, node: "web-x"}
}

// SharedEntryRecord returns the value and the origin of the record that is
// the state of an entry of a key of the store; "" when there is none.
func (s *ClusterState) SharedEntryRecord(key, entry string) (value, origin string) {
	rec, err := s.node.Get(contract.ClassSettings, contract.EntryID(key, entry))
	if err != nil || rec == nil || rec.Deleted {
		return "", ""
	}
	v, err := contract.DecodeValue(rec)
	if err != nil {
		return "", ""
	}
	b, _ := v.Bytes()
	return string(b), rec.Origin
}

// SetFirstKeysTimes shortens how long a node keeps the first keys of the
// browser check back, and returns how to undo it.
func SetFirstKeysTimes(settle, wait time.Duration) (undo func()) {
	a, b := firstKeysSettle, firstKeysWait
	firstKeysSettle, firstKeysWait = settle, wait
	return func() { firstKeysSettle, firstKeysWait = a, b }
}

// SharedEntryState says, for the message of a test that failed, what the
// loop of the shared things holds of an entry of a key of the store: the
// value the node last brought in step, whether a note of another node
// waits, how many rounds ran and when the last one started. It does not
// wait for a round that runs: a round that holds its lock for long is
// itself the finding.
func (s *ClusterState) SharedEntryState(key, entry string) string {
	t := s.genericThing(key)
	deadline := time.Now().Add(2 * time.Second)
	for !s.sharedMu.TryLock() {
		if time.Now().After(deadline) {
			return fmt.Sprintf("a round holds the lock for more than 2 s (rounds %d)", s.sharedRounds.Load())
		}
		<-time.After(10 * time.Millisecond)
	}
	defer s.sharedMu.Unlock()
	mark := "none"
	if m, ok := s.sharedMarks[t.key()][entry]; ok {
		mark = "another value"
		for _, name := range []string{"web-1", "web-2"} {
			if t.marked(entry, m, []byte(`"`+name+`"`)) {
				mark = name
			}
		}
	}
	note := "none"
	if p, ok := s.sharedPending[t.key()][entry]; ok {
		note = fmt.Sprintf("%s from %s", p.v, p.node)
	}
	return fmt.Sprintf("mark %s, note %s, rounds %d, last round %s ago, work left %v",
		mark, note, s.sharedRounds.Load(), time.Since(s.sharedRan).Round(time.Millisecond), s.sharedDue.Load())
}

// SharedWork says how many entries of other gateways wait to be put into a
// thing ("class/id"), a running round included: the count is read between
// two rounds.
func (s *ClusterState) SharedWork(thing string) int {
	s.sharedMu.Lock()
	defer s.sharedMu.Unlock()
	return len(s.sharedPending[thing])
}

// FailEntryLookups makes the next n lookups of the record of one entry of a
// thing ("class/id") fail, and returns how many failed so far.
func (s *ClusterState) FailEntryLookups(thing, entry string, n int) (failed func() int) {
	var left, done atomic.Int64
	left.Store(int64(n))
	s.sharedMu.Lock()
	defer s.sharedMu.Unlock()
	s.sharedGet = func(th, k string) (*contract.Record, error) {
		if th == thing && k == entry && left.Add(-1) >= 0 {
			done.Add(1)
			return nil, errors.New("test: the record is not read")
		}
		class, id, _ := strings.Cut(th, "/")
		return s.node.Get(class, contract.EntryID(id, k))
	}
	return func() int { return int(done.Load()) }
}

// FailClassState makes the next n reads of the records of the group fail
// that a gateway makes for one thing ("class/id") at its first round in
// step, and returns how many failed so far. Set before the loops run
// (apptest.Options.BeforeLoops) it meets the first round.
func (s *ClusterState) FailClassState(thing string, n int) (failed func() int) {
	var left, done atomic.Int64
	left.Store(int64(n))
	s.sharedMu.Lock()
	defer s.sharedMu.Unlock()
	s.sharedState = func(th string) ([]*contract.Record, error) {
		if th == thing && left.Add(-1) >= 0 {
			done.Add(1)
			return nil, errors.New("test: the records are not read")
		}
		class, _, _ := strings.Cut(th, "/")
		return s.node.State(class)
	}
	return func() int { return int(done.Load()) }
}

// ShareObject shares a key of the store as an object that is cut into
// entries down to depth, as the website policies are at depth 2, without a
// check of what the value says. Call it on every gateway of the group
// before the key is stored.
func (s *ClusterState) ShareObject(key string, depth int) {
	s.sharedMu.Lock()
	defer s.sharedMu.Unlock()
	t := s.kvThing(key, objectCodec{depth: depth}, nil)
	s.genericThings(context.Background(), false) // the names are listed
	s.shared = append(s.shared, t)
	s.sharedNamed[t.key()] = true
	delete(s.sharedGeneric, key)
}

// MarksForEarlierRelease returns the marks of a key of the store as
// 0.1.0-alpha.15 reads them: entry -> mark.
func (s *ClusterState) MarksForEarlierRelease(key string) map[string]string {
	m := map[string]string{}
	_ = json.Unmarshal([]byte(s.node.Mark(marksV1+contract.ClassSettings+"/"+key)), &m)
	return m
}

// AuditAsks is how many questions this node asked the members for the
// audit log since its start (audit.go).
func (s *ClusterState) AuditAsks() int64 {
	if s.groupData == nil {
		return 0
	}
	return s.groupData.auditAsks.Load()
}

// TakeSharedValue brings a value into force as the sync does (tests).
func (s *ClusterState) TakeSharedValue(ctx context.Context, key string, old, value []byte) error {
	return s.takeSharedValue(ctx, key, old, value)
}

// MarkGenericThings is the note of the keys of the store a gateway shared without
// registration.
const MarkGenericThings = markGenericThings

// NamedCodec takes a list of items apart and puts it together again (namedCodec).
func NamedCodec(name func(item []byte) (string, bool, error)) (split func([]byte) (map[string][]byte, error), join func([]byte, map[string][]byte, []string) ([]byte, error)) {
	c := namedCodec{name: name}
	return c.split, c.join
}

// SetSharedSafety sets after how long the loop of the shared things works although
// nothing changed, and returns how to undo it.
func SetSharedSafety(d time.Duration) (undo func()) {
	old := sharedSafety
	sharedSafety = d
	return func() { sharedSafety = old }
}

// BetweenRounds runs f while the loop of the shared things does nothing.
func (s *ClusterState) BetweenRounds(f func()) {
	s.sharedMu.Lock()
	defer s.sharedMu.Unlock()
	f()
}

// StateWithoutNode is a group without a node: what it would share of the gateway with these
// modules (tests).
func StateWithoutNode(core modules.SchildCore, builtModules modules.BuiltModules) (*ClusterState, error) {
	state := newClusterState(core, config.ClusterConfig{})
	service := NewClusterService(false, state)
	if err := service.Connect(builtModules); err != nil {
		return nil, err
	}
	state.connected.Store(&service.connected)
	return state, nil
}

// SetHashKey makes every node started from now on hash under key, whatever its group: for
// tests that run two groups in one process. It returns how to undo it.
func SetHashKey(key [16]byte) (undo func()) {
	testHashKey = &key
	return func() { testHashKey = nil }
}

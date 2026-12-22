package app

import (
	"context"
	"encoding/json"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/deutschland-schild/schild/gateway/internal/cluster"
	"github.com/deutschland-schild/schild/gateway/internal/core/caddymodule"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/feature/behaviour/impl"
	"github.com/deutschland-schild/schild/gateway/internal/feature/behaviour/impl/behaviour_engine"
	"github.com/deutschland-schild/schild/gateway/internal/feature/behaviour/impl/group_blocks"
	humancheck "github.com/deutschland-schild/schild/gateway/internal/feature/humancheck/impl"
	monitoringimpl "github.com/deutschland-schild/schild/gateway/internal/feature/monitoring/impl"
	"github.com/deutschland-schild/schild/gateway/internal/feature/monitoring/impl/request_ring"
	"github.com/deutschland-schild/schild/gateway/internal/feature/monitoring/reqring"
	"github.com/deutschland-schild/schild/gateway/internal/feature/waf/ruleset"
)

// ConfigHash is the config version the agent API shows (tests).
func (a *App) ConfigHash() string {
	if p := a.configHash.Load(); p != nil {
		return *p
	}
	return ""
}

// GroupConfigVersion is the config version a node tells its group (tests).
var GroupConfigVersion = groupConfigVersion

// TakesForeignRequest reports whether this node would store a request a
// member of its group hands over (tests).
func (s *ClusterState) TakesForeignRequest(e *reqring.RequestEntry) bool {
	return s.groupData != nil && s.groupData.takesRequest(e, time.Now())
}

// RequestsMissed counts requests of other nodes that were gone from their
// log before this node asked (tests).
func (s *ClusterState) RequestsMissed() uint64 {
	if s.groupData == nil {
		return 0
	}
	return s.groupData.requestsMissed.Load()
}

// SetHubShare puts another hub source in for the group (tests).
func (s *ClusterState) SetHubShare(h interface {
	SharedIndex() (ruleset.IndexInfo, []byte, bool)
	WantsIndex(ruleset.IndexInfo) bool
	TakeIndex(ctx context.Context, in ruleset.IndexInfo, gz []byte) error
}) {
	var x hubIndex = h
	s.hubShare.Store(&x)
}

// AgeHumanCheckKeys sets when the keys of the browser check were rotated
// (tests of the rotation). It goes the way of a value of the group.
func (s *ClusterState) AgeHumanCheckKeys(ctx context.Context, at time.Time) error {
	old, err := s.core.Store.Get(ctx, humancheck.StoreKey)
	if err != nil {
		return err
	}
	var st humancheck.PersistentHumanCheckState
	if err := json.Unmarshal(old, &st); err != nil {
		return err
	}
	st.KeysRotatedAt = at
	next, err := json.Marshal(st)
	if err != nil {
		return err
	}
	return s.takeSharedValue(ctx, humancheck.StoreKey, old, next)
}

// CleanVitals bounds the vitals another node told (cluster_status.go).
var CleanVitals = cleanVitals

// SetRequestsLog makes the log of served requests in memory n entries long
// for nodes started afterwards, and returns how to undo it (tests).
func SetRequestsLog(n int) (undo func()) {
	old := requestsLog
	requestsLog = n
	return func() { requestsLog = old }
}

// OneGroupHashKey makes every node started from now on hash under one key,
// whatever its group: for tests that run two groups in one process. It
// returns the function that ends it.
func OneGroupHashKey() func() {
	testGroupHashKey = &[16]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}
	return func() { testGroupHashKey = nil }
}

// PullGroupMetrics asks the members for their metric buckets now, as the
// loop does every ten seconds (cluster_metrics.go).
func (s *ClusterState) PullGroupMetrics(ctx context.Context) {
	if s.groupMetrics != nil {
		s.groupMetrics.round(ctx)
	}
}

// SetFirstSyncWait shortens how long a node that reaches no member waits
// before it serves with the state it has, and returns how to undo it.
func SetFirstSyncWait(d time.Duration) (undo func()) {
	old := firstSyncWaitNS.Swap(int64(d))
	return func() { firstSyncWaitNS.Store(old) }
}

// SetFirstSyncWait overrides firstSyncWait for this node alone (parallel tests).
func (s *ClusterState) SetFirstSyncWait(d time.Duration) { s.firstSyncWaitNS.Store(int64(d)) }

// WaitInStep blocks until the node may act for its group on its own
// (cluster.go).
func (s *ClusterState) WaitInStep(ctx context.Context) error { return s.waitInStep(ctx) }

// SetClocks makes the node see these clock differences to the gateways it
// reaches, instead of what they tell (tests).
func (s *ClusterState) SetClocks(f func() []time.Duration) { s.testClocks.Store(&f) }

// ClockOdd is the rule by which a node knows its clock is the odd one.
var ClockOdd = clockOdd

// WarmDone and WarmFailed report on the handover of the running counts.
func (s *ClusterState) WarmDone() bool   { return s.warmDone.Load() }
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
	if err := s.core.Store.Put(ctx, key, v); err != nil {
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
// their reasons (cluster_per_node.go).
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
	bare := &ClusterState{node: s.node, core: s.core}
	bare.genericSeed()
	bare.addGenericKey(id)
	return bare.sharedGeneric[id]
}

// MonitorImpl and Ring are the monitoring behind Monitor and Requests.
func (a *App) MonitorImpl() *monitoringimpl.Monitor { return a.Monitor.(*monitoringimpl.Monitor) }

func (a *App) Ring() *request_ring.RequestRing { return a.Requests.(*request_ring.RequestRing) }

// SetCapUnreachable says whether schild.db stays above its limit.
func (a *App) SetCapUnreachable(is bool) { a.capUnreachable.Store(is) }

// OrderLock reports whether a lock of the certificate storage waits for the
// node to be in step (cluster_files.go).
var OrderLock = caddymodule.IsOrderLock

// SetBeforeMesh runs f right before the mesh of a node starts (startCluster),
// and returns how to undo it. Not safe while a node starts.
func SetBeforeMesh(f func(*ClusterState)) (undo func()) {
	old := testBeforeMesh
	testBeforeMesh = f
	return func() { testBeforeMesh = old }
}

// behaviour is the module schild.behaviour of the config that runs.
func (a *App) behaviour() *impl.BehaviourService {
	m, _, _ := modules.Find[*impl.BehaviourService](a.core())
	return m
}

// Engine is the engine of that module.
func (a *App) Engine() *behaviour_engine.Engine { return a.behaviour().Engine }

// appOf is the gateway a module got c from.
func appOf(c modules.SchildCore) *App { return c.Caddyfile.(runningCaddyfile).a }

// SetTestBlockRuns sets what runs right after a block of a record started on
// a node, and returns how to take it back.
func SetTestBlockRuns(f func(a *App, incident string)) (undo func()) {
	g := func(c modules.SchildCore, incident string) { f(appOf(c), incident) }
	impl.TestBlockRuns.Store(&g)
	return func() { impl.TestBlockRuns.Store(nil) }
}

// SetWarmRetry sets the retry interval after a failed warm handover and returns
// how to undo it.
func SetWarmRetry(d time.Duration) (undo func()) {
	old := warmRetryNS.Swap(int64(d))
	return func() { warmRetryNS.Store(old) }
}

// SetTestLiftWrite makes f run before a node writes a lift to its group; an
// error of f is the error of the write.
func SetTestLiftWrite(f func(a *App, incident string) error) (undo func()) {
	g := func(c modules.SchildCore, incident string) error { return f(appOf(c), incident) }
	impl.TestLiftWrite.Store(&g)
	return func() { impl.TestLiftWrite.Store(nil) }
}

// SetTestClientBlocks makes f run while a node releases or erases an
// address, after it read the blocks of the client and before it acts.
func SetTestClientBlocks(f func(a *App, done bool)) (undo func()) {
	g := func(c modules.SchildCore, done bool) { f(appOf(c), done) }
	impl.TestClientBlocks.Store(&g)
	return func() { impl.TestClientBlocks.Store(nil) }
}

// HashedBlocks are the incident numbers the hash of blocks covers now.
func (s *ClusterState) HashedBlocks() []string {
	out, _ := s.groupBlocks().GroupBlocks(time.Now())
	sort.Strings(out)
	return out
}

var parallelHashKey sync.Once

// Parallel is t.Parallel for the tests of this package; no test calls
// t.Parallel itself. The package comment of apptest says which test may be
// parallel.
//
// The keyed hashes of the behaviour engine are one per process
// (behaviour_engine.SetHashKey), and a node of a group sets them from its group
// secret when it starts. Groups that run at the same time would break each
// other's tables. So from the first parallel test on, every node hashes
// under one key, as with OneGroupHashKey. That is safe because Go continues
// a parallel test only when every sequential test of the package ended:
// those still run with the key of their own group. It holds for a test
// function only, a subtest continues earlier.
func Parallel(t *testing.T) {
	t.Helper()
	if strings.Contains(t.Name(), "/") {
		t.Fatal("app.Parallel is for a test function, not for a subtest")
	}
	t.Parallel()
	parallelHashKey.Do(func() {
		testGroupHashKey = &[16]byte{16, 15, 14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1}
		behaviour_engine.SetHashKey(*testGroupHashKey)
	})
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

// DropSentCaddyfile and SentCaddyfilePath: the Caddyfile an older version kept.
var (
	DropSentCaddyfile = dropSentCaddyfile
	SentCaddyfilePath = sentCaddyfilePath
)

// IngressInForce is what this gateway runs: the config, the Caddyfile and the
// config behind it.
func (a *App) IngressInForce() (cfgJSON, text []byte, additional string) {
	n := a.ingress.now()
	return n.json, n.text, n.additional
}

// ReleaseMemory is the memory of releases of a node (noteReleased,
// releasedBefore), on its own.
func ReleaseMemory() (note func(ip string, at time.Time), before func(ip string, since, now time.Time) bool, size func() int) {
	s := group_blocks.NewState(nil)
	key := func(ip string) behaviour_engine.Key {
		k, _ := behaviour_engine.KeyOf(netip.MustParseAddr(ip))
		return k
	}
	return func(ip string, at time.Time) { s.NoteReleasedAt(key(ip), at) },
		func(ip string, since, now time.Time) bool { return s.ReleasedBeforeAt(key(ip), since, now) },
		func() int { return s.ReleasedCount() }
}

// SharedThingOrder returns the things with a name in the order of the first sync.
func (s *ClusterState) SharedThingOrder() (keys []string) {
	for _, t := range s.sharedThings() {
		keys = append(keys, t.key())
	}
	return keys
}

// State is the group of this gateway, as the tests look into it.
func (a *App) State() *ClusterState { return a.clusterState }

// Node is its node.
func (s *ClusterState) Node() *cluster.Node { return s.node }

// StateAlone knows what a group would share of this gateway. It has no node.
func (a *App) StateAlone() *ClusterState {
	core := a.core()
	core.Services = core.ForCluster.Running
	return &ClusterState{core: core}
}

// OnSharedKey is onSharedKey (tests).
func (s *ClusterState) OnSharedKey(key string, reload func(ctx context.Context, v []byte)) {
	s.onSharedKey(key, reload)
}

package app

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/deutschland-schild/schild/contract/routes"
	"github.com/deutschland-schild/schild/gateway/internal/core/caddymodule"
	"github.com/deutschland-schild/schild/gateway/internal/feature/behaviour"
	"github.com/deutschland-schild/schild/gateway/internal/feature/blocks"
	"github.com/deutschland-schild/schild/gateway/internal/feature/humancheck"
	"github.com/deutschland-schild/schild/gateway/internal/feature/monitoring"
	"github.com/deutschland-schild/schild/gateway/internal/feature/monitoring/reqring"
	"github.com/deutschland-schild/schild/gateway/internal/feature/waf_crowdsec"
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
func (a *App) TakesForeignRequest(e *reqring.Entry) bool {
	return a.groupData != nil && a.groupData.takesRequest(e, time.Now())
}

// RequestsMissed counts requests of other nodes that were gone from their
// log before this node asked (tests).
func (a *App) RequestsMissed() uint64 {
	if a.groupData == nil {
		return 0
	}
	return a.groupData.requestsMissed.Load()
}

// SetHubShare puts another hub source in for the group (tests).
func (a *App) SetHubShare(h interface {
	SharedIndex() (waf_crowdsec.IndexInfo, []byte, bool)
	WantsIndex(waf_crowdsec.IndexInfo) bool
	TakeIndex(ctx context.Context, in waf_crowdsec.IndexInfo, gz []byte) error
}) {
	var x hubIndex = h
	a.hubShare.Store(&x)
}

// AgeHumanCheckKeys sets when the keys of the browser check were rotated
// (tests of the rotation). It goes the way of a value of the group.
func (a *App) AgeHumanCheckKeys(ctx context.Context, at time.Time) error {
	old, err := a.Store.Get(ctx, humancheck.StoreKey)
	if err != nil {
		return err
	}
	var st humancheck.State
	if err := json.Unmarshal(old, &st); err != nil {
		return err
	}
	st.KeysRotatedAt = at
	next, err := json.Marshal(st)
	if err != nil {
		return err
	}
	return a.takeModuleValue(humancheck.StoreKey)(ctx, old, next)
}

// CleanVitals bounds the vitals another node told (cluster_status.go).
var CleanVitals = cleanVitals

// LeaveTraffic marks the node as draining, as the first step of a stop does.
func (a *App) LeaveTraffic() { a.setDraining() }

// SetRequestsLog makes the log of served requests in memory n entries long
// for nodes started afterwards, and returns how to undo it (tests).
func SetRequestsLog(n int) (undo func()) {
	old := requestsLog
	requestsLog = n
	return func() { requestsLog = old }
}

// ClusterReasons are the baseline reasons the overview takes from the group.
func (a *App) ClusterReasons() []string { return a.clusterReasons() }

// OneGroupHashKey makes every node started from now on hash under one key,
// whatever its group: for tests that run two groups in one process. It
// returns the function that ends it.
func OneGroupHashKey() func() {
	testGroupHashKey = &[16]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}
	return func() { testGroupHashKey = nil }
}

// PullGroupMetrics asks the members for their metric buckets now, as the
// loop does every ten seconds (cluster_metrics.go).
func (a *App) PullGroupMetrics(ctx context.Context) {
	if a.groupMetrics != nil {
		a.groupMetrics.round(ctx)
	}
}

// InService is the readiness of a node of a group (cluster.go).
func (a *App) InService() bool { return a.inService() }

// SetFirstSyncWait shortens how long a node that reaches no member waits
// before it serves with the state it has, and returns how to undo it.
func SetFirstSyncWait(d time.Duration) (undo func()) {
	old := firstSyncWaitNS.Swap(int64(d))
	return func() { firstSyncWaitNS.Store(old) }
}

// SetFirstSyncWait overrides firstSyncWait for this node alone (parallel tests).
func (a *App) SetFirstSyncWait(d time.Duration) { a.firstSyncWaitNS.Store(int64(d)) }

// WaitInStep blocks until the node may act for its group on its own
// (cluster.go).
func (a *App) WaitInStep(ctx context.Context) error { return a.waitInStep(ctx) }

// SetClocks makes the node see these clock differences to the gateways it
// reaches, instead of what they tell (tests).
func (a *App) SetClocks(f func() []time.Duration) { a.testClocks.Store(&f) }

// ClockOdd is the rule by which a node knows its clock is the odd one.
var ClockOdd = clockOdd

// WarmDone and WarmFailed report on the handover of the running counts.
func (a *App) WarmDone() bool   { return a.warmDone.Load() }
func (a *App) WarmFailed() bool { return a.warmFailed.Load() }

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
func (a *App) BreakSharedKey(ctx context.Context, key string, v []byte) error {
	a.sharedMu.Lock()
	defer a.sharedMu.Unlock()
	if err := a.Store.Put(ctx, key, v); err != nil {
		return err
	}
	t := a.genericThing(key)
	entries, err := t.codec.split(v)
	if err != nil {
		return err
	}
	marks := a.marksOf(t)
	base := a.sharedBase[t.key()]
	for k := range marks {
		a.dropMark(t, k)
	}
	for k, e := range entries {
		marks[k], base[k] = sum(e), sum(e)
	}
	a.saveMarks(t)
	return nil
}

// StateRepairs counts the repairs of the state that ran.
func (a *App) StateRepairs() int64 { return a.stateWatch.repairs.Load() }

// StateDiffers reports whether the overview names a state that differs.
func (a *App) StateDiffers() bool { return a.stateDiffers(time.Now()) }

// PerNodeTables are the tables of schild.db that stay on one node, with
// their reasons (cluster_per_node.go).
func PerNodeTables() map[string]string { return perNodeTables }

// SharedThingIDs returns the things registered by hand, per class.
func (a *App) SharedThingIDs() map[string][]string {
	out := map[string][]string{}
	for _, t := range a.sharedThings() {
		out[t.class] = append(out[t.class], t.id)
	}
	return out
}

// SharesStoreKey reports whether a build that names no thing of its own takes a
// key the group holds for one of the store.
func (a *App) SharesStoreKey(id string) bool {
	bare := &App{Cluster: a.Cluster, log: a.log}
	bare.genericSeed()
	bare.addGenericKey(id)
	return bare.sharedGeneric[id]
}

// HostOS returns the system of this server as the monitoring reads it.
func (a *App) HostOS() *monitoring.HostOS { return a.hostOS()() }

// OrderLock reports whether a lock of the certificate storage waits for the
// node to be in step (cluster_files.go).
var OrderLock = caddymodule.IsOrderLock

// SetBeforeMesh runs f right before the mesh of a node starts (startCluster),
// and returns how to undo it. Not safe while a node starts.
func SetBeforeMesh(f func(*App)) (undo func()) {
	old := testBeforeMesh
	testBeforeMesh = f
	return func() { testBeforeMesh = old }
}

// SetTestBlockRuns sets what runs right after a block of a record started on
// a node, and returns how to take it back.
func SetTestBlockRuns(f func(a *App, incident string)) (undo func()) {
	testBlockRuns.Store(&f)
	return func() { testBlockRuns.Store(nil) }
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
	testLiftWrite.Store(&f)
	return func() { testLiftWrite.Store(nil) }
}

// SetGroupBlocksMax sets how many running blocks this node holds before it
// hands no further block to its group.
func (a *App) SetGroupBlocksMax(n int64) { a.groupBlocks.state.SetMaxBlocks(n) }

// SetTestClientBlocks makes f run while a node releases or erases an
// address, after it read the blocks of the client and before it acts.
func SetTestClientBlocks(f func(a *App, done bool)) (undo func()) {
	testClientBlocks.Store(&f)
	return func() { testClientBlocks.Store(nil) }
}

// GroupBlocked is the incident of the block of ip that runs on this node,
// read while no change of the node's blocks is under way.
func (a *App) GroupBlocked(ip netip.Addr) string {
	a.groupBlocks.mu.Lock()
	defer a.groupBlocks.mu.Unlock()
	bi, _ := a.Behaviour.ActiveBlock(ip)
	return bi.Incident
}

// HashedBlocks are the incident numbers the hash of blocks covers now.
func (a *App) HashedBlocks() []string {
	out, _ := a.hashedBlocks(time.Now())
	sort.Strings(out)
	return out
}

// IncidentKnown reports whether the node would draw another number than
// this one for a new block.
func (a *App) IncidentKnown(incident string) bool { return a.incidentKnown(incident) }

var parallelHashKey sync.Once

// Parallel is t.Parallel for the tests of this package; no test calls
// t.Parallel itself. The package comment of apptest says which test may be
// parallel.
//
// The keyed hashes of the behaviour engine are one per process
// (behaviour.SetHashKey), and a node of a group sets them from its group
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
		behaviour.SetHashKey(*testGroupHashKey)
	})
}

// BeforeSharedWrite sets what runs before the sync of this gateway writes a
// thing it put together from the value it read and the entries of other
// nodes; thing is "class/id". A field of the gateway, so a test that sets
// it may run in parallel.
func (a *App) BeforeSharedWrite(f func(thing string)) {
	a.sharedMu.Lock()
	defer a.sharedMu.Unlock()
	a.sharedBeforeWrite = f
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
	s := blocks.New(nil)
	key := func(ip string) behaviour.Key { k, _ := behaviour.KeyOf(netip.MustParseAddr(ip)); return k }
	return func(ip string, at time.Time) { s.NoteReleasedAt(key(ip), at) },
		func(ip string, since, now time.Time) bool { return s.ReleasedBeforeAt(key(ip), since, now) },
		func() int { return s.ReleasedCount() }
}

// RouteLoads is what a gateway of a test did in place of loading its routes
// into Caddy (FakeRouteLoads).
type RouteLoads struct {
	mu          sync.Mutex
	n           int
	last        string
	real        bool
	failPublish int
	failIDs     map[string]bool
	failSteps   map[string]int
	attempts    int
	before      func(id string)
	beforeStore func(step, id string)
	onTake      func(id string, put bool)
	onLoad      func()
	clock       *RouteClock
}

// OnTake sets what runs on this gateway when a record of a route another
// gateway wrote reaches it: with put false once the record is in its store,
// before the gateway takes the lock of its routes for it, and with put true
// once the gateway put the record into its view.
func (l *RouteLoads) OnTake(f func(id string, put bool)) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.onTake = f
}

// Taken returns a channel that is closed when the next record of route id
// reaches this gateway: put false, once it is in its store; put true, once
// the gateway put it into its view. It takes the place of OnTake.
func (l *RouteLoads) Taken(id string, put bool) <-chan struct{} {
	ch := make(chan struct{})
	var once sync.Once
	l.OnTake(func(got string, was bool) {
		if got == id && was == put {
			once.Do(func() { close(ch) })
		}
	})
	return ch
}

// BeforeStore sets what runs on this gateway right before a step of
// FailStore, with the lock of its routes held for step "cancel".
func (l *RouteLoads) BeforeStore(f func(step, id string)) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.beforeStore = f
}

// FailPublishOf makes every write of the record of route id fail on this
// gateway (on true) or pass again.
func (l *RouteLoads) FailPublishOf(id string, on bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.failIDs == nil {
		l.failIDs = map[string]bool{}
	}
	l.failIDs[id] = on
}

// FailStore makes the next n steps of a kind fail on this gateway: "probe"
// is the look of a call, before it loads, whether cluster.db takes a write;
// "cancel" is the note that a route removed before its handover is not
// handed over.
func (l *RouteLoads) FailStore(step string, n int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.failSteps == nil {
		l.failSteps = map[string]int{}
	}
	l.failSteps[step] = n
}

// RouteClock is a clock a test moves, for the loads that records schedule
// on a gateway (RouteLoads.Clock): the debounce runs on it, so a test says
// when a record came and when a load ran, whatever the machine does.
type RouteClock struct {
	mu     sync.Mutex
	now    time.Time
	timers []*routeTimer
}

type routeTimer struct {
	at   time.Time
	f    func()
	done bool
}

// NewRouteClock is a clock that stands at a fixed time.
func NewRouteClock() *RouteClock {
	return &RouteClock{now: time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)}
}

// Now is the time of the clock.
func (c *RouteClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *RouteClock) after(d time.Duration, f func()) (stop func() bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	t := &routeTimer{at: c.now.Add(d), f: f}
	c.timers = append(c.timers, t)
	return func() bool {
		c.mu.Lock()
		defer c.mu.Unlock()
		was := !t.done
		t.done = true
		return was
	}
}

// Advance moves the clock by d and runs, in the goroutine of the caller,
// every timer that is due then, in the order of their times.
func (c *RouteClock) Advance(d time.Duration) {
	c.mu.Lock()
	end := c.now.Add(d)
	c.mu.Unlock()
	for {
		c.mu.Lock()
		var next *routeTimer
		for _, t := range c.timers {
			if !t.done && !t.at.After(end) && (next == nil || t.at.Before(next.at)) {
				next = t
			}
		}
		if next == nil {
			c.now = end
			c.mu.Unlock()
			return
		}
		next.done = true
		c.now = next.at
		c.mu.Unlock()
		next.f()
	}
}

// Clock makes the loads that records schedule on this gateway run on c.
func (l *RouteLoads) Clock(c *RouteClock) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.clock = c
}

// BeforePublish sets what runs on this gateway right before it writes the
// record of a route to the group. The gateway holds the lock of its routes
// then: a record that arrives is not put in before the write is done.
func (l *RouteLoads) BeforePublish(f func(id string)) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.before = f
}

// OnLoad sets what runs on this gateway while it loads routes. The gateway
// does not hold the lock of its routes then: a record that arrives is put
// in.
func (l *RouteLoads) OnLoad(f func()) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.onLoad = f
}

// RealLoads makes the gateway load its routes into Caddy after all; what
// stays of the fake is FailPublish and BeforePublish.
func (l *RouteLoads) RealLoads() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.real = true
}

// Last is the set of routes of the latest load, as "id>upstream" sorted and
// joined by spaces, and how many loads there were.
func (l *RouteLoads) Last() (routes string, n int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.last, l.n
}

// Attempts is how often this gateway set out to write a route record to
// the group, failed writes included.
func (l *RouteLoads) Attempts() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.attempts
}

// FailPublish makes the next n writes of a route record to the group fail
// on this gateway.
func (l *RouteLoads) FailPublish(n int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.failPublish = n
}

var (
	routeFakes     sync.Map // data directory -> *RouteLoads
	routeFakesOnce sync.Once
)

// FakeRouteLoads makes the gateway that runs on dataDir, now or later, note
// its routes instead of loading them into Caddy: a process runs one Caddy,
// and a test of two gateways that both set routes needs neither. Everything
// above the load (the checks, routes.json, the records of the group) runs
// as it is. The hooks stay for the process and answer only for the
// directories named here, so the test may run in parallel.
func FakeRouteLoads(dataDir string) *RouteLoads {
	l := &RouteLoads{}
	routeFakes.Store(dataDir, l)
	routeFakesOnce.Do(func() {
		load := func(a *App, all []routes.Route) (bool, error) {
			v, ok := routeFakes.Load(a.dataDir)
			if !ok {
				return false, nil
			}
			l := v.(*RouteLoads)
			l.mu.Lock()
			real, onLoad := l.real, l.onLoad
			l.mu.Unlock()
			if real {
				return false, nil
			}
			if onLoad != nil {
				onLoad()
			}
			out := make([]string, 0, len(all))
			for _, r := range all {
				out = append(out, r.ID+">"+strings.Join(r.Upstreams, ","))
			}
			sort.Strings(out)
			l.mu.Lock()
			l.n++
			l.last = strings.Join(out, " ")
			l.mu.Unlock()
			return true, nil
		}
		testRouteLoad.Store(&load)
		publish := func(a *App, id string, deleted bool) error {
			v, ok := routeFakes.Load(a.dataDir)
			if !ok {
				return nil
			}
			l := v.(*RouteLoads)
			l.mu.Lock()
			before := l.before
			l.mu.Unlock()
			if before != nil {
				before(id)
			}
			l.mu.Lock()
			defer l.mu.Unlock()
			l.attempts++
			if l.failIDs[id] {
				return errors.New("test: the write of the record of this route fails")
			}
			if l.failPublish > 0 {
				l.failPublish--
				return errors.New("test: the write of the route record fails")
			}
			return nil
		}
		testRoutePublish.Store(&publish)
		store := func(a *App, step, id string) error {
			v, ok := routeFakes.Load(a.dataDir)
			if !ok {
				return nil
			}
			l := v.(*RouteLoads)
			l.mu.Lock()
			before := l.beforeStore
			l.mu.Unlock()
			if before != nil {
				before(step, id)
			}
			l.mu.Lock()
			defer l.mu.Unlock()
			if l.failSteps[step] > 0 {
				l.failSteps[step]--
				return errors.New("test: cluster.db takes no write (" + step + ")")
			}
			return nil
		}
		testRouteStore.Store(&store)
		take := func(a *App, id string, put bool) {
			v, ok := routeFakes.Load(a.dataDir)
			if !ok {
				return
			}
			l := v.(*RouteLoads)
			l.mu.Lock()
			onTake := l.onTake
			l.mu.Unlock()
			if onTake != nil {
				onTake(id, put)
			}
		}
		testRouteTake.Store(&take)
		clock := func(a *App) (func() time.Time, func(time.Duration, func()) func() bool) {
			v, ok := routeFakes.Load(a.dataDir)
			if !ok {
				return nil, nil
			}
			l := v.(*RouteLoads)
			l.mu.Lock()
			defer l.mu.Unlock()
			if l.clock == nil {
				return nil, nil
			}
			return l.clock.Now, l.clock.after
		}
		testRouteClock.Store(&clock)
	})
	return l
}

// SyncRoutes runs the look of the routes now (syncRoutes).
func (a *App) SyncRoutes() { a.syncRoutes() }

// SplitRoutes is splitRoutes, RoutesHeader the line it cuts at for the
// blocks rendered.
var (
	SplitRoutes  = splitRoutes
	RoutesHeader = routesHeader
)

// AdditionalCaddyfile is additionalCaddyfile, RoutesFile the routes.json of
// routes with records at the clocks given (0: no record).
var AdditionalCaddyfile = additionalCaddyfile

func RoutesFile(all []routes.Route, hlc map[string]uint64) ([]byte, error) {
	items, order := map[string]routes.Route{}, map[string]routeOrder{}
	for _, r := range all {
		items[r.ID] = r
		if hlc[r.ID] != 0 {
			order[r.ID] = routeOrder{hlc: hlc[r.ID]}
		}
	}
	return routesFileOf(items, order, nil)
}

// BeforeRouteSwap makes f run in every load of the routes of the gateway on
// dataDir, after the routes to load are decided and before the lock of the
// ingress is taken, until the function returned is called.
func BeforeRouteSwap(dataDir string, f func()) (restore func()) {
	hook := func(a *App) {
		if a.dataDir == dataDir {
			f()
		}
	}
	testRouteSwap.Store(&hook)
	return func() { testRouteSwap.Store(nil) }
}

// ResolveRoutes is resolveRoutes for routes with records at the clocks
// given (0: no record) from the origins given.
func ResolveRoutes(all []routes.Route, hlc map[string]uint64, origin map[string]string) (load []string, lost []RouteConflict) {
	items, order := map[string]routes.Route{}, map[string]routeOrder{}
	for _, r := range all {
		items[r.ID] = r
		if hlc[r.ID] != 0 {
			order[r.ID] = routeOrder{hlc: hlc[r.ID], origin: origin[r.ID]}
		}
	}
	l, m := resolveRoutes(items, order)
	for _, r := range l {
		load = append(load, r.ID)
	}
	for _, c := range m {
		lost = append(lost, c)
	}
	sort.Slice(lost, func(i, j int) bool { return lost[i].ID < lost[j].ID })
	return load, lost
}

// RouteHandoverPath is where a gateway keeps the list of the routes it has
// to hand over.
func RouteHandoverPath(dataDir string) string { return filepath.Join(dataDir, routesHandoverFileName) }

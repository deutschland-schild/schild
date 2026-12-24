package impl

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	contract "github.com/deutschland-schild/schild/contract/cluster"
	"github.com/deutschland-schild/schild/gateway/internal/core/auditlog"
	"github.com/deutschland-schild/schild/gateway/internal/core/jobs"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/core/store"
	group "github.com/deutschland-schild/schild/gateway/internal/feature/cluster"
	"github.com/deutschland-schild/schild/gateway/internal/feature/cluster/config"
	"github.com/deutschland-schild/schild/gateway/internal/feature/cluster/impl/mesh"
	"github.com/deutschland-schild/schild/gateway/internal/feature/monitoring"
	"github.com/deutschland-schild/schild/gateway/internal/lib/buildinfo"
)

// ClusterState is this gateway as a node of its group. All of it outlives a reload:
//
//   - The node has the port of the mesh and the connections. A new one would take the
//     gateway out of traffic until it had come in step again, and two cannot hold
//     cluster.db.
//   - The rest is how far this gateway came with the others: what is in step, what
//     waits, the cursors, what the others said last. Their loops go on, because a
//     message that arrives in between has to find its handler.
//
// Nothing here belongs to one config. It calls the modules of the config in force. The settings
// are no exception: a reload that changes one is refused.
type ClusterState struct {
	// dependencies
	core     modules.SchildCore
	settings config.ClusterConfig
	gateway  group.Gateway // empty before Open
	// connected are the modules of the config in force (ClusterService.TakeOver).
	connected atomic.Pointer[connectedModules]
	node      *mesh.Node // nil before Open

	// lifecycleLock guards the count of the configs that are started. The node ends with
	// the last one: a config that follows starts before the one before it stops.
	lifecycleLock  sync.Mutex
	startedConfigs int
	// background is what the handlers of the node work with, until the loops end.
	background context.Context
	cancel     context.CancelFunc
	stopLoops  []func()
	// running: a config was started, so the node takes part, and the last stop closes it.
	running atomic.Bool
	// draining: this node left traffic and stops.
	draining atomic.Bool
	// numbers and requests are of the monitoring, nil while they are off. They are
	// the same through every reload.
	numbers  monitoring.Numbers
	requests monitoring.Requests
	// requestsKeepHours is monitoring.requests.keep_hours, also the same.
	requestsKeepHours int
	// files are the certificates, nil without a Caddyfile.
	files *groupFiles

	// readyNoted is the readiness the log last named (noteReadiness).
	readyNoted, readyNotedOnce atomic.Bool
	// groupData shares events, incidents and requests (data.go);
	// erased: when each address was erased in the group.
	groupData *groupData
	// groupMetrics: the metric buckets of the other gateways (metrics.go).
	groupMetrics *groupMetrics
	erased       erasedSet
	// groupVersions: the config and build versions the other gateways of
	// the group told; groupConfig is this node's (status.go).
	groupVersions groupVersions
	// firstKeysSince, firstKeysLead: since when this node keeps back a thing
	// made once for the group, and since when it keeps the group's tasks
	// (holdFirstKeys; under sharedMu).
	firstKeysSince, firstKeysLead time.Time
	firstKeysDone                 bool
	// sharedApplied: what the node took of its group was applied once since
	// it came in step; inStepNoted: the mark for it is written (InService).
	sharedApplied, inStepNoted atomic.Bool
	// The loop of the shared things works only when there is something to
	// do (shared.go syncShared). storeWatch: whether schild.db
	// changed; sharedDue: a round is asked for; sharedRan, sharedWasSynced:
	// the last round (under sharedMu); sharedRounds counts the rounds that
	// worked (tests). stateGen moves with everything that may change the
	// state this node hashes (fingerprint.go).
	storeWatch      *store.Watcher
	sharedDue       atomic.Bool
	sharedRan       time.Time
	sharedWasSynced bool
	sharedRounds    atomic.Int64
	stateGen        atomic.Uint64
	// Keys of the store shared without registration (shared_generic.go);
	// guarded by sharedMu, the hooks by their own lock.
	// sharedRepair: classes whose things are compared with the group's
	// records in the next round (fingerprint.go).
	sharedRepair               map[string]bool
	stateWatch                 stateWatch
	sharedNamed, sharedGeneric map[string]bool
	sharedGenericCaught        bool
	sharedHooksMu              sync.Mutex
	sharedHooks                map[string]func(context.Context, []byte)
	// warmDone: the running counts of the group were taken at the start, or
	// there was nobody to take them from; warmFailed: a member was in reach
	// and they were not taken (warm.go). clockOut: the node left
	// traffic because its clock is off the group's (clock.go).
	warmDone, warmFailed, clockOut atomic.Bool
	// firstSyncWaitNS overrides the process-wide firstSyncWait for this node
	// alone (tests: parallel warm-start tests on slow CI runners).
	firstSyncWaitNS atomic.Int64
	// testClocks stands in for the clocks of the members in reach (tests).
	testClocks  atomic.Pointer[func() []time.Duration]
	groupConfig atomic.Pointer[string]
	// shared are the whole values the group shares (shared.go);
	// sharedMu around taking and publishing them.
	shared   []sharedThing
	sharedMu sync.Mutex
	// sharedPending: entries other nodes changed, per thing, waiting for
	// the loop; sharedMarks: what this node last brought in step, per thing
	// and entry; sharedCaught: things whose group entries were taken once.
	sharedPending map[string]map[string]pendingEntry
	// sharedBeforeWrite, when set, runs before the sync writes a thing it
	// put together (tests: a change made on this node at that moment).
	sharedBeforeWrite func(thing string)
	// sharedGet, when set, stands in for the lookup of the record of an
	// entry (entryRecord); tests make a lookup fail with it.
	sharedGet func(thing, entry string) (*contract.Record, error)
	// sharedState, when set, stands in for the read of the records of the
	// class of a thing ("class/id") at its first round in step
	// (classState); tests make it fail.
	sharedState func(thing string) ([]*contract.Record, error)
	sharedMarks map[string]map[string]string
	// sharedBase: per thing and entry the hash of the bytes this node held
	// when it brought the entry in step, the mark 0.1.0-alpha.15 reads
	// (marksOf).
	sharedBase   map[string]map[string]string
	sharedCaught map[string]bool
	// hubShare is the hub source as the group shares its index
	// (hub.go); tests put another one in.
	hubShare atomic.Pointer[hubIndex]
}

func NewClusterState(core modules.SchildCore, settings config.ClusterConfig) *ClusterState {
	return &ClusterState{core: core, settings: settings}
}

// Open opens the node and binds the port of the mesh. A node that cannot run (its port
// is taken, its key does not load, it belongs to no group) refuses the start, so no
// gateway of a group runs alone while its readiness answer says 200.
func (s *ClusterState) Open(gateway group.Gateway) error {
	s.gateway = gateway
	dir := mesh.Dir(s.core.DataDir)
	node, err := mesh.Open(mesh.Options{Dir: dir, Listen: s.settings.Listen, Log: s.core.Log, Peers: s.settings.Peers})
	if errors.Is(err, mesh.ErrNoGroup) {
		return fmt.Errorf("cluster.enabled, but this node belongs to no group: set cluster.secret_file (the same file on every node, schild cluster secret makes one) and cluster.peers, or set cluster.enabled false: %w", err)
	}
	if err != nil {
		return fmt.Errorf("cluster: the node does not open (%w): a node key that does not load belongs to its owner alone (chmod 0600 node.key) or, when it is broken, goes with its cluster directory (%s), which the next start makes anew from cluster.secret_file; or set cluster.enabled false", err, dir)
	}
	if err := node.Bind(); err != nil {
		node.Close()
		return fmt.Errorf("cluster: the mesh does not listen (%w): free the port or change cluster.listen, or set cluster.enabled false", err)
	}
	s.node = node
	s.background, s.cancel = context.WithCancel(context.Background())
	return nil
}

// start is called for each config that starts, stop for each that stops. The node takes
// part from the first start to the last stop.
func (s *ClusterState) start() {
	s.lifecycleLock.Lock()
	defer s.lifecycleLock.Unlock()
	if s.startedConfigs++; s.startedConfigs == 1 {
		s.startNode()
	}
}

func (s *ClusterState) stop() {
	s.lifecycleLock.Lock()
	defer s.lifecycleLock.Unlock()
	if s.startedConfigs--; s.startedConfigs == 0 {
		s.stopNode()
	}
}

// startNode starts the node and its loops. Every handler of the node is registered before
// the mesh runs, so no record or message that arrives at once misses its handler.
func (s *ClusterState) startNode() {
	ctx, node := s.background, s.node
	counting := s.connected.Load().monitoring
	s.numbers, s.requests = counting.Numbers(), counting.Requests()
	s.requestsKeepHours = counting.Settings().RequestsKeepHours
	node.SetBlockCount(s.groupBlockCount)
	s.running.Store(true)
	// The gateway ends the loops of all modules at once, before it stops this one. A loop
	// that asks another node then has to give up, or everybody waits for the answer.
	s.loop("cluster-background", func(ctx context.Context) {
		<-ctx.Done()
		s.cancel()
	})
	if node.Removed() {
		s.core.Log.Warn("cluster: this node was removed from its group. It serves with the state it has and shares nothing. To take it out for good: cluster.enabled false; to bring it back: delete its cluster directory and start schild again")
	}
	s.auditClusterJoined(ctx)
	s.joinGroupBlocks()
	s.loop("cluster-ready", tick(time.Second, s.noteReadiness))
	s.startSharedState(ctx)
	s.startCounts(ctx)
	s.startGroupData(ctx)
	s.startGroupMetrics(ctx)
	s.startGroupHub(ctx)
	s.startGroupHostCheck(ctx)
	s.startGroupVersions(ctx)
	s.startClockWatch(ctx)
	if s.core.Config().CaddyIngress() {
		s.startGroupFiles(ctx, s.gateway.StorageRoot())
	}
	if f := testBeforeMesh; f != nil {
		f(s)
	}
	s.loop("cluster", func(ctx context.Context) {
		if err := node.Run(ctx); err != nil {
			s.core.Log.Error("cluster: the mesh stopped, this gateway runs with its last state", "err", err)
			<-ctx.Done()
		}
	})
}

// stopLoopsWait is how long stopNode waits for the loops, those of the mesh included.
const stopLoopsWait = 5 * time.Second

// stopNode ends the loops and the mesh, and then closes cluster.db, which they use.
func (s *ClusterState) stopNode() {
	s.cancel()
	var loops sync.WaitGroup
	for _, stop := range s.stopLoops {
		loops.Go(stop)
	}
	s.stopLoops = nil
	ended := make(chan struct{})
	go func() {
		loops.Wait()
		close(ended)
	}()
	select {
	case <-ended:
	case <-time.After(stopLoopsWait):
		s.core.Log.Warn("cluster: loops of the group still run, cluster.db is closed anyway")
	}
	s.closeNode()
}

// closeNode gives the port back and closes cluster.db.
func (s *ClusterState) closeNode() {
	if s.node != nil {
		s.node.Close()
	}
}

// Destruct closes the node when no config was ever started, and does nothing otherwise:
// the last stop closes it. When Caddy ends, Destruct can come before the gateway stops,
// and the group is still needed then.
func (s *ClusterState) Destruct() error {
	if !s.running.Load() {
		s.closeNode()
	}
	return nil
}

func (s *ClusterState) Records() group.GroupRecords {
	if !s.running.Load() {
		return nil
	}
	return s.node
}

func (s *ClusterState) Files() group.Files {
	if s.files == nil { // a nil pointer is no nil interface
		return nil
	}
	return s.files
}

func (s *ClusterState) Jobs() (jobs.Store, jobs.Lead) { return s.node.Jobs() }

func (s *ClusterState) Leaving() bool { return s.draining.Load() }

// loop runs f in the background until the node stops.
func (s *ClusterState) loop(name string, f func(ctx context.Context)) {
	s.stopLoops = append(s.stopLoops, s.core.Loop(name, f))
}

// testBeforeMesh, in tests, runs right before the mesh starts.
var testBeforeMesh func(*ClusterState)

// firstSyncWait is how long a node that reaches no member waits before it
// says it is in service with the state it has.
var firstSyncWaitNS atomic.Int64 // zero means default 10s; tests shorten it

// firstSyncWait reads it: loops of a node read while a test sets.
func firstSyncWait() time.Duration {
	if ns := firstSyncWaitNS.Load(); ns > 0 {
		return time.Duration(ns)
	}
	return 10 * time.Second
}

// firstSyncWait is this node's own wait when overridden by a test, else the
// process-wide firstSyncWait.
func (s *ClusterState) firstSyncWait() time.Duration {
	if ns := s.firstSyncWaitNS.Load(); ns > 0 {
		return time.Duration(ns)
	}
	return firstSyncWait()
}

// InService is the readiness of a node of a group, next to the gate's own
// (/.schild/readyz, the health check of the balancer): not while it drains,
// and not before it took the state of the group and applied it, so a node
// that just started lets nobody pass whom the group blocks.
//
// A node that reaches no member serves after ten seconds with the state it
// has, but only when it was in step with its group once: a node that never
// was (a fresh one, one the group refused) holds nothing of the group and
// stays out of traffic until it reaches a member. A node that reaches a
// member and cannot take what it has (its clock is far behind) stays out
// too, as long as that lasts.
func (s *ClusterState) InService() bool {
	if s.draining.Load() {
		return false
	}
	node := s.node
	if node.Removed() {
		// Removed, it serves with the state it has and says so.
		return true
	}
	if node.Synced() {
		// What was taken is applied by syncShared; the first round after
		// the node came in step has to be through.
		if !s.sharedApplied.Load() {
			return false
		}
		// The running counts of the group are taken too, or it is settled
		// that they cannot be (warm.go): limits and scenarios judge
		// the first request with what the group counted before.
		if !s.warmDone.Load() {
			return false
		}
		// A clock a minute off the group's, and the node knows it is the odd
		// one (clock.go).
		return !s.clockOut.Load()
	}
	if time.Since(s.core.Started) <= s.firstSyncWait() || len(node.Reachable()) > 0 {
		return false
	}
	return node.Mark(markInStep) != ""
}

// waitInStep blocks until this node may act for its group on its own: it is
// in step, or it was once and reaches no member after the wait (the rule of
// InService, without the drain). A node that never was in step waits until
// it reaches a member, or until ctx ends.
func (s *ClusterState) waitInStep(ctx context.Context) error {
	node := s.node
	for {
		if node.Removed() || node.Synced() {
			return nil
		}
		if time.Since(s.core.Started) > firstSyncWait() && len(node.Reachable()) == 0 && node.Mark(markInStep) != "" {
			return nil
		}
		t := time.NewTimer(100 * time.Millisecond)
		select {
		case <-ctx.Done():
			t.Stop()
			return ctx.Err()
		case <-t.C:
		}
	}
}

// noteReadiness says in the log when this node leaves or enters traffic by
// the rule of InService, and why it is out: a person who finds the
// readiness answer 503 finds the reason there (N3 of the second lab run:
// the log of a node that waited for its group said nothing).
func (s *ClusterState) noteReadiness() {
	node := s.node
	if s.draining.Load() {
		return
	}
	in := s.InService()
	said := s.readyNotedOnce.Swap(true)
	if was := s.readyNoted.Swap(in); said && was == in {
		return
	}
	switch {
	case in:
		s.core.Log.Info("cluster: this node is in service (readiness 200)")
	case node.Synced():
		s.core.Log.Info("cluster: this node is out of traffic (readiness 503): it applies what it took of its group")
	case len(node.Reachable()) > 0:
		s.core.Log.Warn("cluster: this node is out of traffic (readiness 503): it reaches a member and has not taken the state of the group yet; when this lasts, look at the clocks (schild cluster status)")
	case node.Mark(markInStep) == "":
		s.core.Log.Warn("cluster: this node is out of traffic (readiness 503): it never was in step with its group and reaches no member (cluster.peers, the mesh port, the cluster secret); it stays out until it reaches one")
	default:
		s.core.Log.Info("cluster: this node is out of traffic (readiness 503): it reaches no member yet and serves alone with the state it has after the wait", "wait", firstSyncWait().String())
	}
}

// markInStep notes in the node's store that it was in step with its group
// once (see InService).
const markInStep = "in_step"

func (s *ClusterState) groupBlockCount() int {
	if b := s.connected.Load().blocks; b != nil {
		return b.GroupBlockCount()
	}
	return 0
}

// joinGroupBlocks brings the blocks of clients in line with the records of the
// group before the mesh runs, and has the node tell the module of new ones. A
// reload makes the module anew, so each call takes the one in force.
func (s *ClusterState) joinGroupBlocks() {
	b := s.connected.Load().blocks
	if b == nil {
		return
	}
	node := s.node
	node.Refuse(contract.ClassIncidentBlocks, func(rec *contract.Record) bool { return s.connected.Load().blocks.RefuseBlock(rec) })
	node.On(contract.ClassIncidentBlocks, func(rec *contract.Record) { s.connected.Load().blocks.TakeBlock(rec) })
	node.On(contract.ClassLifts, func(rec *contract.Record) { s.connected.Load().blocks.TakeLift(rec) })
	b.JoinGroup()
}

// tellCounts tells the other nodes what this one counted in the last second.
func (s *ClusterState) tellCounts(ctx context.Context) {
	c := s.connected.Load().counts
	if c == nil {
		return
	}
	body := c.NewCounts()
	if body == nil || s.node.Removed() {
		return
	}
	s.node.Tell(ctx, tellCounts, body)
}

const tellCounts = "counts"

// startCounts makes limits and scenarios count for the group
// (behaviour_engine/shared.go). Without the group's hash key the nodes would
// compare hashes that mean nothing to each other, so it stays off.
func (s *ClusterState) startCounts(ctx context.Context) {
	if s.core.GroupHashKey == nil {
		s.core.Log.Warn("cluster: this node holds no hash key of its group: limits and scenarios count per node. Stop schild, delete its cluster directory and start it again: it sets itself up from cluster.secret_file")
		s.warmDone.Store(true) // nothing is counted for the group, nothing to take
		return
	}
	c := s.connected.Load().counts
	if c == nil { // no module that counts
		s.warmDone.Store(true)
		return
	}
	c.ShareCounts()
	s.startWarm(ctx)
	s.node.OnTell(tellCounts, func(_ string, body []byte) {
		s.connected.Load().counts.TakeCounts(body) // a reload keeps the modules
	})
	s.loop("cluster-counts", tick(time.Second, func() { s.tellCounts(ctx) }))
}

// auditClusterJoined writes cluster.join once for this node and its group:
// the node entered the group.
func (s *ClusterState) auditClusterJoined(ctx context.Context) {
	node := s.node
	if s.core.Audit == nil || node.Removed() {
		return
	}
	mark := "joined:" + node.Group() + ":" + node.ID()
	if v, err := s.core.Store.AuditState(ctx, mark); err != nil || v != "" {
		return
	}
	err := s.core.Audit.Tx(ctx, func(ctx context.Context, rec *auditlog.Rec) error {
		rec.Add(auditlog.Entry{Action: "cluster.join", Operation: "system:cluster", Actor: auditlog.System(), Subject: node.ID(),
			After: map[string]any{"name": node.Name(), "version": buildinfo.String()}})
		return s.core.Store.SetAuditState(ctx, mark, "1")
	})
	if err != nil {
		s.core.Log.Warn("audit log: the entry into the group is not recorded", "err", err)
	}
}

var _ group.Group = (*ClusterState)(nil)

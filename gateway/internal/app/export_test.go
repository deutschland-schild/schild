package app

import (
	"context"
	"encoding/json"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/deutschland-schild/schild/gateway/internal/core/caddymodule"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/feature/behaviour/impl"
	"github.com/deutschland-schild/schild/gateway/internal/feature/behaviour/impl/behaviour_engine"
	"github.com/deutschland-schild/schild/gateway/internal/feature/behaviour/impl/group_blocks"
	clusterimpl "github.com/deutschland-schild/schild/gateway/internal/feature/cluster/impl"
	humancheck "github.com/deutschland-schild/schild/gateway/internal/feature/humancheck/impl"
	monitoringimpl "github.com/deutschland-schild/schild/gateway/internal/feature/monitoring/impl"
	"github.com/deutschland-schild/schild/gateway/internal/feature/monitoring/impl/request_ring"
)

// ConfigHash is the config version the agent API shows (tests).
func (a *App) ConfigHash() string {
	if p := a.configHash.Load(); p != nil {
		return *p
	}
	return ""
}

// OneGroupHashKey makes every node started from now on hash under one key,
// whatever its group: for tests that run two groups in one process. It
// returns the function that ends it.
func OneGroupHashKey() func() {
	testGroupHashKey = &[16]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}
	return func() { testGroupHashKey = nil }
}

// MonitorImpl and Ring are the monitoring behind Monitor and Requests.
func (a *App) MonitorImpl() *monitoringimpl.Monitor { return a.Monitor.(*monitoringimpl.Monitor) }

func (a *App) Ring() *request_ring.RequestRing { return a.Requests.(*request_ring.RequestRing) }

// SetCapUnreachable says whether schild.db stays above its limit.
func (a *App) SetCapUnreachable(is bool) { a.capUnreachable.Store(is) }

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

// State is the group of this gateway, as the tests look into it.
func (a *App) State() *clusterimpl.ClusterState {
	s, _ := a.Group().(*clusterimpl.ClusterState)
	return s
}

// StateAlone knows what a group would share of this gateway. It has no node.
func (a *App) StateAlone() *clusterimpl.ClusterState {
	return clusterimpl.NewClusterState(a.core())
}

// AgeHumanCheckKeys sets when the keys of the browser check were rotated
// (tests of the rotation). It goes the way of a value of the group.
func (a *App) AgeHumanCheckKeys(ctx context.Context, at time.Time) error {
	old, err := a.Store.Get(ctx, humancheck.StoreKey)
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
	return a.StateAlone().TakeSharedValue(ctx, humancheck.StoreKey, old, next)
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

// OrderLock reports whether a lock of the certificate storage waits for the
// node to be in step (feature/cluster/impl/files.go).
var OrderLock = caddymodule.IsOrderLock

package core

import (
	"net/netip"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/deutschland-schild/schild/gateway/internal/core/caddy_config"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	agentapi "github.com/deutschland-schild/schild/gateway/internal/feature/agentapi/impl"
	"github.com/deutschland-schild/schild/gateway/internal/feature/behaviour/impl"
	"github.com/deutschland-schild/schild/gateway/internal/feature/behaviour/impl/behaviour_engine"
	"github.com/deutschland-schild/schild/gateway/internal/feature/behaviour/impl/group_blocks"
	blocked_addresses "github.com/deutschland-schild/schild/gateway/internal/feature/blocked_addresses/impl"
	clusterimpl "github.com/deutschland-schild/schild/gateway/internal/feature/cluster/impl"
	"github.com/deutschland-schild/schild/gateway/internal/feature/events"
	"github.com/deutschland-schild/schild/gateway/internal/feature/monitoring"
	monitoringimpl "github.com/deutschland-schild/schild/gateway/internal/feature/monitoring/impl"
	"github.com/deutschland-schild/schild/gateway/internal/feature/monitoring/impl/request_ring"
	"github.com/deutschland-schild/schild/gateway/internal/feature/storage"
	"github.com/deutschland-schild/schild/gateway/internal/feature/storage/store"
	"github.com/deutschland-schild/schild/gateway/internal/feature/waf"
)

// ConfigHash is the config version the agent API shows (tests).
func (gw *Gateway) ConfigHash() string {
	if r := gw.rules(); r != nil {
		return agentapi.ConfigVersion(gw.schildYAML(), r.LocalText())
	}
	return agentapi.ConfigVersion(gw.schildYAML(), "")
}

// SettingsDropped: settings stored by the dashboard were not applied at the start, and have
// not been saved again since.
func (gw *Gateway) SettingsDropped() bool {
	stored, _ := modules.FindRequired[storage.Storage](gw.modules.Load().running)
	r := gw.rules()
	return stored.RetentionNotApplied() || r != nil && r.SettingsDropped()
}

// rules is the module that inspects the requests, nil in a build without it.
func (gw *Gateway) rules() waf.Rules {
	m, _ := modules.FindOrAbsent[waf.Rules](gw.modules.Load().running, nil)
	return m
}

// EventLog is the one of the config that runs.
func (gw *Gateway) EventLog() events.EventLog {
	m, _ := modules.FindRequired[events.EventLog](gw.modules.Load().running)
	return m
}

// database is schild.db.
func (gw *Gateway) database() *store.Store {
	m, _ := modules.FindRequired[storage.Storage](gw.modules.Load().running)
	return m.Database()
}

// monitoring is the module schild.monitoring of the config that runs.
func (gw *Gateway) monitoring() monitoring.Monitoring {
	m, _ := modules.FindRequired[monitoring.Monitoring](gw.modules.Load().running)
	return m
}

// MonitorImpl and Ring are what the monitoring counts and the requests it keeps.
func (gw *Gateway) MonitorImpl() *monitoringimpl.Monitor {
	return gw.monitoring().Numbers().(*monitoringimpl.Monitor)
}

func (gw *Gateway) Ring() *request_ring.RequestRing {
	return gw.monitoring().Requests().(*request_ring.RequestRing)
}

// behaviour is the module schild.behaviour of the config that runs.
func (gw *Gateway) behaviour() *impl.BehaviourService {
	m, _ := modules.FindRequired[*impl.BehaviourService](gw.modules.Load().running)
	return m
}

// blockedAddresses is the module schild.blocked_addresses of the config that runs.
func (gw *Gateway) blockedAddresses() *blocked_addresses.BlockedAddressesService {
	m, _ := modules.FindRequired[*blocked_addresses.BlockedAddressesService](gw.modules.Load().running)
	return m
}

// Engine is the engine of the module schild.behaviour.
func (gw *Gateway) Engine() *behaviour_engine.Engine { return gw.behaviour().Engine }

// gatewayOf is the gateway a module got c from.
func gatewayOf(c modules.SchildCore) *Gateway { return c.Caddyfile.(runningCaddyfile).gw }

// SetTestBlockRuns sets what runs right after a block of a record started on
// a node, and returns how to take it back.
func SetTestBlockRuns(f func(gw *Gateway, incident string)) (undo func()) {
	g := func(c modules.SchildCore, incident string) { f(gatewayOf(c), incident) }
	impl.TestBlockRuns.Store(&g)
	return func() { impl.TestBlockRuns.Store(nil) }
}

// SetTestLiftWrite makes f run before a node writes a lift to its group; an
// error of f is the error of the write.
func SetTestLiftWrite(f func(gw *Gateway, incident string) error) (undo func()) {
	g := func(c modules.SchildCore, incident string) error { return f(gatewayOf(c), incident) }
	impl.TestLiftWrite.Store(&g)
	return func() { impl.TestLiftWrite.Store(nil) }
}

// SetTestClientBlocks makes f run while a node releases or erases an
// address, after it read the blocks of the client and before it acts.
func SetTestClientBlocks(f func(gw *Gateway, done bool)) (undo func()) {
	g := func(c modules.SchildCore, done bool) { f(gatewayOf(c), done) }
	impl.TestClientBlocks.Store(&g)
	return func() { impl.TestClientBlocks.Store(nil) }
}

var parallelHashKey sync.Once

// setGroupHashKey is clusterimpl.SetHashKey (export_group_test.go). A release build has no
// such hook, and no test with a group.
var setGroupHashKey = func([16]byte) (undo func()) { return func() {} }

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
		t.Fatal("core.Parallel is for a test function, not for a subtest")
	}
	t.Parallel()
	parallelHashKey.Do(func() {
		key := [16]byte{16, 15, 14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1}
		setGroupHashKey(key)
		behaviour_engine.SetHashKey(key)
	})
}

// DropSentCaddyfile and SentCaddyfilePath: the Caddyfile an older version kept.
var (
	DropSentCaddyfile = caddy_config.DropSentCaddyfile
	SentCaddyfilePath = func(dataDir string) string { return filepath.Join(dataDir, "ingress", "sent.caddyfile") }
)

// IngressInForce is what this gateway runs: the config, the Caddyfile and the
// site blocks of the dynamic routes behind it.
func (gw *Gateway) IngressInForce() (cfgJSON, text []byte, additional string) {
	n := gw.ingress.Now()
	return n.JSON, n.Text, n.SiteBlocksOfModules["schild.dynamic_routes"]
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
var OrderLock = clusterimpl.IsOrderLock

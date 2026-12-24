package impl

import (
	"context"
	"strings"
	"sync/atomic"
	"time"

	contractconfig "github.com/deutschland-schild/schild/contract/config"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/feature/allowlist"
	"github.com/deutschland-schild/schild/gateway/internal/feature/audit_log"
	"github.com/deutschland-schild/schild/gateway/internal/feature/behaviour"
	"github.com/deutschland-schild/schild/gateway/internal/feature/behaviour/config"
	"github.com/deutschland-schild/schild/gateway/internal/feature/behaviour/impl/behaviour_engine"
	"github.com/deutschland-schild/schild/gateway/internal/feature/bots"
	"github.com/deutschland-schild/schild/gateway/internal/feature/cluster"
	"github.com/deutschland-schild/schild/gateway/internal/feature/events"
	"github.com/deutschland-schild/schild/gateway/internal/feature/geo"
	"github.com/deutschland-schild/schild/gateway/internal/feature/hot_path"
	"github.com/deutschland-schild/schild/gateway/internal/feature/integrationapi"
	"github.com/deutschland-schild/schild/gateway/internal/feature/released_clients"
	"github.com/deutschland-schild/schild/gateway/internal/feature/storage"
	"github.com/deutschland-schild/schild/gateway/internal/feature/storage/store"
	"github.com/deutschland-schild/schild/gateway/internal/lib/background_loops"
)

// BehaviourService is the behaviour rules, rate limits and blocks of one config, on
// the state all configs of the gateway share:
//
//   - NewBehaviourService changes nothing in the state: the config can still be refused.
//     Only the first one reads from schild.db what people changed in the settings
//   - UseSettings puts the settings in force and, once per start of the gateway,
//     brings back the blocks kept in schild.db
//   - Start writes blocks to schild.db and shares them with the group in the background
//   - Stop ends that. Blocks and counts stay for the next config
type BehaviourService struct {
	*BehaviourState

	// dependencies
	core   modules.SchildCore
	config config.BehaviourConfig
	// of Connect
	allowlist allowlist.Allowlist
	geo       geo.Geo
	cluster   cluster.Group // nil without a group
	inGroup   bool
	store     *store.Store
	// recordSettings is storage.Storage.RecordSettings.
	recordSettings func(ctx context.Context)
	events         events.EventLog
	audit          audit_log.AuditLog
	released       released_clients.ReleasedClients

	// instantiated
	Engine     *behaviour_engine.Engine
	forHotPath *EngineForHotPath

	// state
	loops background_loops.BackgroundLoops
	// settings are config with what people changed: those in force.
	settings atomic.Pointer[config.BehaviourConfig]
	// site is what the core said last (UseSettings). Under runtime.mu.
	site modules.Settings
	// installedAt is the first start of the data directory, from UseSettings on.
	installedAt time.Time
}

const (
	sweepEvery = time.Minute
	// roundEvery is how often the blocks here and those of the group are
	// compared.
	roundEvery = 250 * time.Millisecond
)

// NewBehaviourService works by the config file alone. What people changed comes in Load.
func NewBehaviourService(cfg config.BehaviourConfig, core modules.SchildCore, s *BehaviourState) *BehaviourService {
	m := &BehaviourService{BehaviourState: s, core: core, config: cfg, loops: background_loops.BackgroundLoops{Log: core.Log}, site: modules.Settings{Site: core.Config()}}
	m.settings.Store(&cfg)
	s.runtime.mu.Lock()
	defer s.runtime.mu.Unlock()
	m.Engine = behaviour_engine.NewEngine(s.engine, m.engineConfig())
	m.forHotPath = &EngineForHotPath{Engine: m.Engine}
	return m
}

// engineConfig is called with runtime.mu held.
func (m *BehaviourService) engineConfig() behaviour_engine.Config {
	dash := map[string]bool{}
	for _, l := range m.runtime.change.RateLimits {
		dash[l.ID] = true
	}
	return behaviour_engine.Config{Behaviour: *m.settings.Load(), Dashboard: dash, GatewayObserve: m.site.Mode == contractconfig.ModeObserve, InstalledAt: m.installedAt}
}

func (m *BehaviourService) Connect(others modules.Others) (err error) {
	if m.allowlist, err = modules.FindOrAbsent[allowlist.Allowlist](others, allowlist.NoAllowlist); err != nil {
		return err
	}
	if m.geo, err = modules.FindOrAbsent(others, geo.NoGeo); err != nil {
		return err
	}
	catalogue, err := modules.FindOrAbsent[bots.Bots](others, nil)
	if err != nil {
		return err
	}
	if catalogue != nil {
		m.forHotPath.Bots = catalogue
	}
	if m.released, err = modules.FindOrAbsent[released_clients.ReleasedClients](others, released_clients.NoReleasedClients); err != nil {
		return err
	}
	m.forHotPath.Released = m.released
	group, err := modules.FindOrAbsent(others, cluster.Alone)
	if err != nil {
		return err
	}
	m.cluster, m.inGroup = group.Group(), group.Identity().InGroup()
	if key := group.Identity().HashKey; key != nil {
		// Before the first entry: the tables of the engine spread theirs by these hashes.
		behaviour_engine.SetHashKey(*key)
	}
	found, err := modules.FindRequired[storage.Storage](others)
	if err != nil {
		return err
	}
	m.store, m.recordSettings = found.Database(), found.RecordSettings
	if m.events, err = modules.FindOrAbsent(others, events.NoEventLog); err != nil {
		return err
	}
	m.audit, err = modules.FindOrAbsent(others, audit_log.NoAuditLog(m.store))
	return err
}

// Load puts what people changed on top of the config. It returns an error when that does not
// fit the config. For the first config of the gateway it leaves that out instead, so that the
// gateway starts. The blocks of clients wait for UseSettings.
func (m *BehaviourService) Load(ctx context.Context) error {
	r := &m.runtime
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.loaded {
		r.loaded = true
		m.kept.store, m.eventLog = m.store, m.events
		m.loadRuntimeSettings(ctx)
	}
	settings, err := m.effective(r.change)
	if err != nil {
		return err
	}
	m.settings.Store(&settings)
	m.Engine.SetConfig(m.engineConfig())
	return nil
}

func (m *BehaviourService) BehaviourStage() hot_path.BehaviourStage {
	return m.forHotPath.BehaviourStage()
}

// UseSettings also brings back the kept blocks, the first time: they need the
// modules schild.geo and schild.allowlist, which have loaded what they stored by then.
func (m *BehaviourService) UseSettings(ctx context.Context, s modules.Settings) {
	installedAt := m.store.InstalledAt(ctx)
	m.runtime.mu.Lock()
	m.site, m.installedAt = s, installedAt
	if settings, err := m.effective(m.runtime.change); err == nil {
		m.settings.Store(&settings)
	} else {
		// A change came between CheckSettings and here. This config goes on with the
		// changes from before it, so no protection ends.
		m.core.Log.Error("a change of the behaviour settings is not applied", "err", err)
	}
	m.runtime.inForce = m
	m.Engine.SetConfig(m.engineConfig())
	m.runtime.mu.Unlock()
	m.restore.Do(func() { m.restoreBlocks(ctx) })
}

func (*BehaviourService) StartSlot() modules.StartSlot { return modules.StartSlotFeatures }

func (*BehaviourService) StopSlot() modules.StopSlot { return modules.StopSlotFeatures }

func (m *BehaviourService) Start() {
	if old := m.settings.Load().ObservedInsteadOfChallenge; len(old) > 0 {
		m.core.Log.Warn("the mode challenge of behaviour scenarios is gone and read as observe: set block or observe instead", "scenarios", strings.Join(old, ", "))
	}
	m.loops.Start(context.Background(), "behaviour-blocks", m.kept.run)
	m.loops.Start(context.Background(), "behaviour-sweep", every(sweepEvery, m.Engine.Sweep))
	if m.inGroup {
		m.loops.Start(context.Background(), "cluster-blocks", every(roundEvery, m.publishGroupBlocks))
	}
}

func (m *BehaviourService) Stop() { m.loops.Stop() }

func every(d time.Duration, f func()) func(context.Context) {
	return func(ctx context.Context) {
		t := time.NewTicker(d)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				f()
			}
		}
	}
}

var (
	_ modules.SchildService                       = (*BehaviourService)(nil)
	_ modules.LoadsStoredState                    = (*BehaviourService)(nil)
	_ modules.ConnectsToOthers                    = (*BehaviourService)(nil)
	_ hot_path.ProvidesBehaviourStage             = (*BehaviourService)(nil)
	_ modules.TakesSettings                       = (*BehaviourService)(nil)
	_ behaviour.Blocks                            = (*BehaviourService)(nil)
	_ behaviour.EndsBlocks                        = (*BehaviourService)(nil)
	_ behaviour.ReleasesIncidents                 = (*BehaviourService)(nil)
	_ integrationapi.ProvidesIntegrationEndpoints = (*BehaviourService)(nil)
	_ behaviour.Rules                             = (*BehaviourService)(nil)
	_ cluster.SharesBlocks                        = (*BehaviourService)(nil)
	_ cluster.SharesCounts                        = (*BehaviourService)(nil)
	_ cluster.HasSharedValues                     = (*BehaviourService)(nil)
)

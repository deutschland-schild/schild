package impl

import (
	"context"
	"strings"
	"sync/atomic"
	"time"

	contractconfig "github.com/deutschland-schild/schild/contract/config"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/feature/behaviour"
	"github.com/deutschland-schild/schild/gateway/internal/feature/behaviour/config"
	"github.com/deutschland-schild/schild/gateway/internal/feature/behaviour/impl/behaviour_engine"
	"github.com/deutschland-schild/schild/gateway/internal/feature/behaviour/impl/requests"
	"github.com/deutschland-schild/schild/gateway/internal/feature/cluster"
)

// BehaviourService is the behaviour rules, rate limits and blocks of one config, on
// the state all configs of the gateway share:
//
//   - NewBehaviourService changes nothing in the state: the config can still be refused
//   - UseSettings puts the settings in force and, once per start of the gateway,
//     brings back the blocks kept in schild.db
//   - Start writes blocks to schild.db and shares them with the group in the background
//   - Stop ends that. Blocks and counts stay for the next config
type BehaviourService struct {
	*BehaviourState

	// dependencies
	core   modules.SchildCore
	config config.BehaviourConfig

	// instantiated
	*requests.Checker

	// state
	stopLoops []func()
	// settings are config with what people changed: those in force.
	settings atomic.Pointer[config.BehaviourConfig]
}

const (
	sweepEvery = time.Minute
	// roundEvery is how often the blocks here and those of the group are
	// compared.
	roundEvery = 250 * time.Millisecond
)

func NewBehaviourService(cfg config.BehaviourConfig, core modules.SchildCore, s *BehaviourState) *BehaviourService {
	m := &BehaviourService{BehaviourState: s, core: core, config: cfg, Checker: &requests.Checker{
		Engine:        behaviour_engine.NewEngine(s.engine, engineConfig(&cfg, modules.Settings{Site: core.Config()})),
		WebsiteBlocks: s.websites.PersistentWebsiteBlocksState,
		Released:      core.ForBehaviour.Released,
	}}
	m.settings.Store(&cfg)
	return m
}

func engineConfig(settings *config.BehaviourConfig, s modules.Settings) behaviour_engine.Config {
	dash := map[string]bool{}
	for _, l := range s.DashboardLimits {
		dash[l.ID] = true
	}
	return behaviour_engine.Config{Behaviour: *settings, Dashboard: dash, GatewayObserve: s.Mode == contractconfig.ModeObserve, InstalledAt: s.InstalledAt}
}

// UseSettings also brings back the kept blocks, the first time: they need the
// modules schild.geo and schild.allowlist, which NewBehaviourService cannot ask yet.
func (m *BehaviourService) UseSettings(ctx context.Context, s modules.Settings) {
	settings, err := effectiveSettings(m.config, behaviour.StoredSettings{Change: s.BehaviourChange, RateLimits: s.DashboardLimits})
	if err != nil {
		// The core asked MergeSettings before. The settings in force stay, so no
		// protection ends.
		m.core.Log.Error("the changed behaviour settings do not fit and are not applied", "err", err)
		settings = *m.settings.Load()
	}
	m.settings.Store(&settings)
	m.Engine.SetConfig(engineConfig(&settings, s))
	m.restore.Do(func() { m.restoreBlocks(ctx) })
}

func (m *BehaviourService) Start() {
	if old := m.settings.Load().ObservedInsteadOfChallenge; len(old) > 0 {
		m.core.Log.Warn("the mode challenge of behaviour scenarios is gone and read as observe: set block or observe instead", "scenarios", strings.Join(old, ", "))
	}
	m.stopLoops = append(m.stopLoops,
		m.core.Loop("behaviour-blocks", m.kept.run),
		m.core.Loop("behaviour-sweep", every(sweepEvery, m.Engine.Sweep)))
	if m.core.InGroup {
		m.stopLoops = append(m.stopLoops, m.core.Loop("cluster-blocks", every(roundEvery, m.publishGroupBlocks)))
	}
}

func (m *BehaviourService) Stop() {
	for _, stop := range m.stopLoops {
		stop()
	}
	m.stopLoops = nil
}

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
	_ modules.SchildService    = (*BehaviourService)(nil)
	_ behaviour.Behaviour      = (*BehaviourService)(nil)
	_ modules.TakesSettings    = (*BehaviourService)(nil)
	_ behaviour.Blocks         = (*BehaviourService)(nil)
	_ behaviour.EndsBlocks     = (*BehaviourService)(nil)
	_ behaviour.WebsiteBlocks  = (*BehaviourService)(nil)
	_ behaviour.Rules          = (*BehaviourService)(nil)
	_ behaviour.MergesSettings = (*BehaviourService)(nil)
	_ cluster.SharesBlocks     = (*BehaviourService)(nil)
	_ cluster.SharesCounts     = (*BehaviourService)(nil)
	_ cluster.HasSharedValues  = (*BehaviourService)(nil)
)

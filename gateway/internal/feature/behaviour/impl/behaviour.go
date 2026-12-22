// Package impl is the module schild.behaviour around its engine: what it stores,
// writes into the audit log and shares with the group, and what the dashboard
// and the APIs ask it (FEAT-04 to FEAT-06). The engine in the package above and
// the package requests know none of this, because they run in the path of every
// request.
package impl

import (
	"context"
	"time"

	"github.com/deutschland-schild/schild/contract/config"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/feature/behaviour"
	"github.com/deutschland-schild/schild/gateway/internal/feature/behaviour/requests"
)

const (
	sweepEvery = time.Minute
	// roundEvery is how often the blocks here and those of the group are
	// compared.
	roundEvery = 250 * time.Millisecond
)

// Behaviour is the module in one config: its settings on the state of the
// gateway.
type Behaviour struct {
	*BehaviourState
	*requests.Protection
	core  modules.SchildCore
	stops []func()
}

// New returns the module of a config. It leaves the state as it is: the config
// may still be refused.
func New(core modules.SchildCore, s *BehaviourState) *Behaviour {
	return &Behaviour{BehaviourState: s, core: core, Protection: &requests.Protection{
		Engine:        behaviour.NewEngine(s.engine, engineConfig(modules.Settings{Site: core.Config()})),
		WebsiteBlocks: s.websites.PersistentWebsiteBlocksState,
		Released:      core.ForBehaviour.Released,
	}}
}

func engineConfig(s modules.Settings) behaviour.Config {
	dash := map[string]bool{}
	for _, l := range s.DashboardLimits {
		dash[l.ID] = true
	}
	return behaviour.Config{Behaviour: s.Behaviour, Dashboard: dash, GatewayObserve: s.Mode == config.ModeObserve, InstalledAt: s.InstalledAt}
}

// UseSettings also brings back the kept blocks, the first time: they need the
// modules schild.geo and schild.allowlist, which New cannot ask yet.
func (m *Behaviour) UseSettings(ctx context.Context, s modules.Settings) {
	m.Engine.SetConfig(engineConfig(s))
	m.restore.Do(func() { m.restoreBlocks(ctx) })
}

func (m *Behaviour) Start() {
	m.stops = append(m.stops,
		m.core.Loop("behaviour-blocks", m.kept.run),
		m.core.Loop("behaviour-sweep", every(sweepEvery, m.Engine.Sweep)))
	if m.core.InGroup {
		m.stops = append(m.stops, m.core.Loop("cluster-blocks", every(roundEvery, m.publishGroupBlocks)))
	}
}

func (m *Behaviour) Stop() {
	for _, stop := range m.stops {
		stop()
	}
	m.stops = nil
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
	_ modules.SchildService   = (*Behaviour)(nil)
	_ modules.Behaviour       = (*Behaviour)(nil)
	_ modules.TakesSettings   = (*Behaviour)(nil)
	_ modules.Blocks          = (*Behaviour)(nil)
	_ modules.EndsBlocks      = (*Behaviour)(nil)
	_ modules.WebsiteBlocks   = (*Behaviour)(nil)
	_ modules.BehaviourRules  = (*Behaviour)(nil)
	_ modules.SharesBlocks    = (*Behaviour)(nil)
	_ modules.SharesCounts    = (*Behaviour)(nil)
	_ modules.HasSharedValues = (*Behaviour)(nil)
)

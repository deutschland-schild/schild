package gate

import (
	"time"

	"github.com/deutschland-schild/schild/contract/rules"
	"github.com/deutschland-schild/schild/gateway/internal/feature/behaviour"
	"github.com/deutschland-schild/schild/gateway/internal/feature/behaviour/impl/behaviour_engine"
	"github.com/deutschland-schild/schild/gateway/internal/feature/behaviour/impl/requests"
	"github.com/deutschland-schild/schild/gateway/internal/feature/waf"
	"github.com/deutschland-schild/schild/gateway/internal/feature/waf/impl/engine"
)

// testWAF is the module schild.waf without its repositories: crs and local
// block in their mode and a crowdsec rule only detects.
type testWAF struct {
	engine.Engine
	repos interface { // nil: as above
		Effect(website string, repository rules.Repository, id int, mode string, now time.Time) rules.Rule
	}
}

var _ waf.WAF = (*testWAF)(nil)

func (w *testWAF) Instance() waf.Instance {
	if inst := w.Current(); inst != nil {
		return inst
	}
	return nil
}

func (w *testWAF) Effect(website string, repository rules.Repository, id int, mode string, now time.Time) rules.Rule {
	if w.repos != nil {
		return w.repos.Effect(website, repository, id, mode, now)
	}
	in := rules.Input{Mode: mode, State: rules.StateBlock, Origin: rules.OriginRelease, Now: now.Unix()}
	if repository == rules.RepoCrowdsec {
		in.State = rules.StateDetect
	}
	return rules.Compute(in)
}

// useEngine has g inspect with inst from the next request on.
func useEngine(g *Gate, inst *engine.Instance) {
	m := *g.mods.Load()
	if w, ok := m.WAF.(*testWAF); ok {
		w.Swap(inst)
		return
	}
	w := &testWAF{}
	w.Swap(inst)
	m.WAF = w
	g.UseModules(m)
}

// alsoUse is UseModules that keeps the modules most tests need: the WAF, the
// allowlist, the geo lookup, the bot catalogue and the monitoring of g, unless m has its own.
func alsoUse(g *Gate, m Modules) {
	now := g.mods.Load()
	m.WAF = now.WAF
	if m.Behaviour == nil {
		m.Behaviour = now.Behaviour
	}
	if m.Allowlist == nil {
		m.Allowlist = now.Allowlist
	}
	if m.Geo == nil {
		m.Geo = now.Geo
	}
	if m.AccessLock == nil {
		m.AccessLock = NoModules().AccessLock
	}
	if m.Crawlers == nil {
		m.Crawlers = NoModules().Crawlers
	}
	if m.Bots == nil {
		m.Bots = now.Bots
	}
	if m.Monitoring == nil {
		m.Monitoring = now.Monitoring
	}
	g.UseModules(m)
}

// withoutMonitoring is g with monitoring.enabled false.
func withoutMonitoring(g *Gate) {
	m := *g.mods.Load()
	m.Monitoring = nil
	g.UseModules(m)
}

// useBehaviour puts the module schild.behaviour on e with these blocks for a
// website, or takes it away (nil).
func useBehaviour(g *Gate, e *behaviour_engine.Engine, blocks ...behaviour.WebsiteBlock) {
	m := *g.mods.Load()
	m.Behaviour = nil
	if e != nil {
		p := &requests.Checker{Engine: e, WebsiteBlocks: behaviour_engine.NewPersistentWebsiteBlocksState(), Released: g.Exceptions}
		p.WebsiteBlocks.Set(blocks)
		m.Behaviour = p
	}
	g.UseModules(m)
}

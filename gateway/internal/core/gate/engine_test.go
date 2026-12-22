package gate

import (
	"time"

	"github.com/deutschland-schild/schild/contract/rules"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/feature/waf"
	"github.com/deutschland-schild/schild/gateway/internal/feature/waf/impl/engine"
)

// testWAF is the module schild.waf without its repositories: crs and local
// block in their mode and a crowdsec rule only detects.
type testWAF struct {
	engine.Engine
	repos interface { // nil: as above
		Effect(website, repository string, id int, mode string, now time.Time) rules.Rule
	}
}

var _ modules.WAF = (*testWAF)(nil)

func (w *testWAF) Instance() waf.Instance {
	if inst := w.Current(); inst != nil {
		return inst
	}
	return nil
}

func (w *testWAF) Effect(website, repository string, id int, mode string, now time.Time) rules.Rule {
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
// allowlist, the geo lookup and the bot catalogue of g, unless m has its own.
func alsoUse(g *Gate, m Modules) {
	now := g.mods.Load()
	m.WAF = now.WAF
	if m.Allowlist == nil {
		m.Allowlist = now.Allowlist
	}
	if m.Geo == nil {
		m.Geo = now.Geo
	}
	if m.Bots == nil {
		m.Bots = now.Bots
	}
	g.UseModules(m)
}

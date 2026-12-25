package request_path

import (
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/deutschland-schild/schild/contract/decisions"
	"github.com/deutschland-schild/schild/contract/rules"
	"github.com/deutschland-schild/schild/gateway/internal/apptest/test_config"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	behaviour "github.com/deutschland-schild/schild/gateway/internal/feature/behaviour/impl"
	"github.com/deutschland-schild/schild/gateway/internal/feature/behaviour/impl/behaviour_engine"
	blocked_addresses_contract "github.com/deutschland-schild/schild/gateway/internal/feature/blocked_addresses"
	blocked_addresses "github.com/deutschland-schild/schild/gateway/internal/feature/blocked_addresses/impl"
	bots_contract "github.com/deutschland-schild/schild/gateway/internal/feature/bots"
	bots "github.com/deutschland-schild/schild/gateway/internal/feature/bots/impl"
	"github.com/deutschland-schild/schild/gateway/internal/feature/hot_path"
	humancheck "github.com/deutschland-schild/schild/gateway/internal/feature/humancheck/impl"
	monitoring "github.com/deutschland-schild/schild/gateway/internal/feature/monitoring/impl"
	released_clients "github.com/deutschland-schild/schild/gateway/internal/feature/released_clients/impl"
	"github.com/deutschland-schild/schild/gateway/internal/feature/waf"
	"github.com/deutschland-schild/schild/gateway/internal/feature/waf/impl/engine"
	"github.com/deutschland-schild/schild/gateway/internal/feature/waf/impl/request_inspection"
)

// testWAF is the module schild.waf without its repositories: crs and local
// block in their mode and a crowdsec rule only detects.
type testWAF struct {
	engine.Engine
	*request_inspection.Inspector
	released *released_clients.ReleasedClientsState
	repos    interface { // nil: as above
		Effect(website string, repository rules.Repository, id int, mode string, now time.Time) rules.Rule
	}
}

var _ waf.CalledFromHotPath = (*testWAF)(nil)

func newTestWAF() *testWAF {
	w := &testWAF{released: released_clients.NewReleasedClientsState()}
	w.Inspector = request_inspection.NewInspector(w)
	return w
}

// wafOf is the module schild.waf of g.
func wafOf(g *Gate) *testWAF { return g.mods.Load().WAF.(*testWAF) }

// releasedOf are the clients that the rules of g let pass, none in a build without them.
func releasedOf(g *Gate) *released_clients.ReleasedClientsState {
	if w, ok := g.mods.Load().WAF.(*testWAF); ok {
		return w.released
	}
	return released_clients.NewReleasedClientsState()
}

func (w *testWAF) Released(client netip.Addr, source decisions.Source, now time.Time) bool {
	return w.released.Has(client, source, now)
}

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
	w := newTestWAF()
	w.Swap(inst)
	m.WAF = w
	g.UseModules(m)
}

// alsoUse is UseModules that keeps the modules most tests need: the WAF, the
// allowlist, the geo lookup and the events of g, unless m has its own, and every listener.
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
	if m.BlockedAddresses == nil {
		m.BlockedAddresses = now.BlockedAddresses
	}
	if m.HumanCheck == nil {
		m.HumanCheck = NoModules().HumanCheck
	}
	if m.Events == nil {
		m.Events = now.Events
	}
	m.Finished = slices.Concat(now.Finished, m.Finished)
	if m.Group == nil {
		m.Group = now.Group
	}
	g.UseModules(m)
}

// humanCheckService is schild.humancheck next to a module with the bot
// catalogue, nil without one.
func humanCheckService(t *testing.T, state *humancheck.HumanCheckState, catalogue *bots.BotDetector) *humancheck.HumanCheckService {
	t.Helper()
	service := humancheck.NewHumanCheckService(modules.SchildCore{}, state)
	builtModules := modules.BuiltModules{test_config.Storage(nil)}
	if catalogue != nil {
		builtModules = append(builtModules, &bots.BotsService{BotDetector: catalogue})
	}
	if err := service.Connect(builtModules); err != nil {
		t.Fatal(err)
	}
	return service
}

// withoutMonitoring is g with monitoring.enabled false.
func withoutMonitoring(g *Gate) {
	m := *g.mods.Load()
	m.Finished = slices.DeleteFunc(slices.Clone(m.Finished), func(stage hot_path.FinishedStage) bool {
		_, counts := stage.(*monitoring.Monitor)
		return counts
	})
	g.UseModules(m)
}

// useBehaviour puts the module schild.behaviour on e, or takes it away (nil).
func useBehaviour(g *Gate, e *behaviour_engine.Engine) {
	if e == nil {
		m := *g.mods.Load()
		m.Behaviour = NoModules().Behaviour
		g.UseModules(m)
		return
	}
	useBehaviourWithBots(g, e, nil)
}

// useBehaviourWithBots puts the module schild.behaviour on e, next to a module with the bot
// catalogue.
func useBehaviourWithBots(g *Gate, e *behaviour_engine.Engine, catalogue bots_contract.BotMatcher) {
	m := *g.mods.Load()
	m.Behaviour = &behaviour.EngineForHotPath{Engine: e, Released: releasedOf(g), Bots: catalogue}
	g.UseModules(m)
}

// blockForWebsite puts the module schild.blocked_addresses with these blocks on g.
func blockForWebsite(g *Gate, blocks ...blocked_addresses_contract.BlockedAddress) {
	state := blocked_addresses.NewBlockedAddressesState()
	state.PutInForce(blocks)
	alsoUse(g, Modules{BlockedAddresses: state})
}

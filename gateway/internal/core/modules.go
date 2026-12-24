package core

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"sync"
	"sync/atomic"

	contractapi "github.com/deutschland-schild/schild/contract/agentapi"
	"github.com/deutschland-schild/schild/contract/config"
	"github.com/deutschland-schild/schild/gateway/internal/core/caddy_config"
	"github.com/deutschland-schild/schild/gateway/internal/core/gate"
	"github.com/deutschland-schild/schild/gateway/internal/core/host_commands"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/feature/agentapi"
	"github.com/deutschland-schild/schild/gateway/internal/feature/allowlist"
	"github.com/deutschland-schild/schild/gateway/internal/feature/behaviour"
	"github.com/deutschland-schild/schild/gateway/internal/feature/bots"
	"github.com/deutschland-schild/schild/gateway/internal/feature/cluster"
	group "github.com/deutschland-schild/schild/gateway/internal/feature/cluster"
	"github.com/deutschland-schild/schild/gateway/internal/feature/crawlers"
	"github.com/deutschland-schild/schild/gateway/internal/feature/dashboard"
	"github.com/deutschland-schild/schild/gateway/internal/feature/geo"
	"github.com/deutschland-schild/schild/gateway/internal/feature/humancheck"
	"github.com/deutschland-schild/schild/gateway/internal/feature/metrics"
	"github.com/deutschland-schild/schild/gateway/internal/feature/monitoring"
	"github.com/deutschland-schild/schild/gateway/internal/feature/waf"
)

// LoadedModules are the modules Caddy loaded for one config.
type LoadedModules struct {
	Factories map[string]modules.SchildServiceFactory // by their ID in Caddy
	// Settings are the JSON they were loaded from, by their name in it
	// (apps.schild.modules). The core knows none of them. It puts them into every
	// config it makes itself, or a website added while it runs would reset them.
	Settings map[string]json.RawMessage
	// AtConfigEnd is SchildCore.AtConfigEnd. Who loaded the modules knows when their
	// config ends.
	AtConfigEnd func(f func() error)
}

// moduleSet are the modules of one config. A reload makes a new set, and puts
// it in the place of the old one when Caddy has started the config.
type moduleSet struct {
	ids []string
	// factories are LoadedModules.Factories: a config made while the gateway runs goes
	// through them.
	factories map[string]modules.SchildServiceFactory
	running   modules.Others
	gate      gate.Modules // those the gate asks
	bots      bots.Bots    // the bot catalogue, nil without its module
	rules     waf.Rules    // schild.waf, nil without it
	// metrics is schild.metrics.
	metrics metrics.HasMetrics
	// monitoring is schild.monitoring.
	monitoring monitoring.Monitoring
	// takeEvents are those of running that want events (module_listeners.go).
	takeEvents []modules.EventLogObserver
	// allowlist is the one to edit.
	allowlist allowlist.EditsAllowlist
	// dashboard listens for the dashboard.
	dashboard dashboard.HasListener
	// group is the module that shares with the other gateways.
	group group.HasGroup
	// caddyfile changes the Caddyfile while the gateway runs.
	caddyfile          modules.LoadsSiteBlocks
	takeSettings       []modules.TakesSettings
	locksWebsites      []modules.LocksWebsites
	pausesChanges      []modules.PausesChangesDuringReload
	hasWebsiteSettings []modules.HasWebsiteSettings
	hasCommands        []host_commands.HasCommands
	// groupJobs are the jobs that only one gateway of a group does, by their name.
	groupJobs map[string]modules.GroupJob
	// sharesJobs keeps their notes and their lock for the group.
	sharesJobs cluster.HasJobsOfGroup
	// next are the settings of the config while it does not run yet.
	next atomic.Pointer[config.Site]
	// settings is LoadedModules.Settings.
	settings map[string]json.RawMessage
	// atConfigEnd is LoadedModules.AtConfigEnd.
	atConfigEnd func(f func() error)
}

// sameSettings reports whether the modules of set have these settings.
func (set *moduleSet) sameSettings(settings map[string]json.RawMessage) bool {
	return maps.EqualFunc(set.settings, settings, func(a, b json.RawMessage) bool { return bytes.Equal(a, b) })
}

// core is what the modules of this gateway get now.
func (gw *Gateway) core() modules.SchildCore { return gw.coreOf(gw.modules.Load()) }

func (gw *Gateway) coreOf(set *moduleSet) modules.SchildCore {
	return modules.SchildCore{Store: gw.Store, Audit: gw.Audit, Events: gw.Events, Sites: gw.Sites, DataDir: gw.dataDir, Log: gw.log, BotsNow: gw.opts.BotsNow,
		InGroup: gw.groupNodeID != "", GroupHashKey: gw.groupHashKey,
		Caddyfile:   runningCaddyfile{gw},
		Started:     gw.started,
		NoListeners: gw.opts.NoListeners,
		AtConfigEnd: set.atConfigEnd,
		Config: func() *config.Site {
			if next := set.next.Load(); next != nil {
				return next
			}
			return gw.Config()
		},
		ForIntegrationAPI: gw.forIntegrationAPI(), ForWAF: gw.forWAF(),
		ForBehaviour: modules.ForBehaviour{Released: gw.Gate.Exceptions, Incident: gw.Gate.QueueIncident, SettingsChanged: gw.noteChangedSettings}, ForMonitoring: gw.forMonitoring(),
		ForAgentAPI: gw.forAgentAPI(), ForDashboard: gw.forDashboard}
}

// makeModules takes the modules of a config with the settings next through Build, Connect
// and Load. They do not work yet: useModules puts them to work. After an error none of
// them does, and the modules that run stay as they are.
func (gw *Gateway) makeModules(ctx context.Context, loaded LoadedModules, next *config.Site) (*moduleSet, error) {
	from := loaded.Factories
	if next == nil {
		next = gw.Config()
	}
	if err := caddy_config.CheckModuleListeners(next, from); err != nil {
		return nil, err
	}
	set := &moduleSet{ids: slices.Sorted(maps.Keys(from)), factories: from, settings: loaded.Settings, atConfigEnd: loaded.AtConfigEnd}
	set.next.Store(next)
	core := gw.coreOf(set)
	for _, id := range set.ids {
		m, err := from[id].Build(ctx, core)
		if err != nil {
			return nil, fmt.Errorf("module %s: %w", id, err)
		}
		if err := modules.CheckSlots(m); err != nil {
			return nil, fmt.Errorf("module %s: %w", id, err)
		}
		set.running = append(set.running, m)
	}
	if err := set.connect(); err != nil {
		return nil, err
	}
	if err := set.load(ctx); err != nil {
		return nil, err
	}
	return set, nil
}

// connect looks up who does what among the modules that were built: for the core in the
// fields of set, and for the modules that call others. Nobody searches later. The gate
// compares its modules with nil, so what it asks is nil in a build without the module.
func (set *moduleSet) connect() (err error) {
	set.gate.Guards = modules.All[modules.Guard](set.running)
	if set.gate.Crawlers, err = modules.FindOrAbsent[crawlers.CrawlerControl](set.running, nil); err != nil {
		return err
	}
	if set.gate.Geo, err = modules.FindOrAbsent[geo.Geo](set.running, nil); err != nil {
		return err
	}
	if set.gate.HumanCheck, err = modules.FindOrAbsent[humancheck.HumanCheck](set.running, nil); err != nil {
		return err
	}
	if set.gate.Allowlist, err = modules.FindOrAbsent[allowlist.Allowlist](set.running, nil); err != nil {
		return err
	}
	if set.gate.Behaviour, err = modules.FindOrAbsent[behaviour.Behaviour](set.running, nil); err != nil {
		return err
	}
	if set.bots, err = modules.FindOrAbsent[bots.Bots](set.running, nil); err != nil {
		return err
	}
	set.gate.Bots = set.bots
	if set.rules, err = modules.FindOrAbsent[waf.Rules](set.running, nil); err != nil {
		return err
	}
	if set.rules != nil { // a nil pointer is no nil interface
		set.gate.WAF = set.rules
	}
	if set.metrics, err = modules.FindOrAbsent(set.running, metrics.NoMetrics); err != nil {
		return err
	}
	if set.monitoring, err = modules.FindOrAbsent(set.running, monitoring.NoMonitoring); err != nil {
		return err
	}
	if n := set.monitoring.Numbers(); n != nil {
		set.gate.Monitoring = n
	}
	if set.allowlist, err = modules.FindOrAbsent(set.running, allowlist.NoAllowlist); err != nil {
		return err
	}
	if set.dashboard, err = modules.FindOrAbsent(set.running, dashboard.NoListener); err != nil {
		return err
	}
	if set.group, err = modules.FindOrAbsent(set.running, group.Alone); err != nil {
		return err
	}
	if set.caddyfile, err = modules.FindOrAbsent(set.running, modules.NeverLoadsSiteBlocks); err != nil {
		return err
	}
	if _, err = modules.FindOrAbsent[agentapi.HasSwitch](set.running, nil); err != nil {
		return err
	}
	if _, err = modules.FindOrAbsent[dashboard.Pages](set.running, nil); err != nil {
		return err
	}
	set.takeEvents = modules.All[modules.EventLogObserver](set.running)
	set.takeSettings = modules.All[modules.TakesSettings](set.running)
	set.locksWebsites = modules.All[modules.LocksWebsites](set.running)
	set.pausesChanges = modules.All[modules.PausesChangesDuringReload](set.running)
	set.hasWebsiteSettings = modules.All[modules.HasWebsiteSettings](set.running)
	set.hasCommands = modules.All[host_commands.HasCommands](set.running)
	if set.sharesJobs, err = modules.FindOrAbsent(set.running, cluster.NoJobsOfGroup); err != nil {
		return err
	}
	set.groupJobs = map[string]modules.GroupJob{}
	for _, m := range modules.All[modules.HasGroupJobs](set.running) {
		for _, j := range m.GroupJobs() {
			set.groupJobs[j.Name] = j
		}
	}
	for i, m := range set.running {
		if m, ok := m.(modules.ConnectsToOthers); ok {
			if err := m.Connect(set.running); err != nil {
				return fmt.Errorf("module %s: %w", set.ids[i], err)
			}
		}
	}
	return nil
}

// load has the modules read what they have stored.
func (set *moduleSet) load(ctx context.Context) error {
	for i, m := range set.running {
		if m, ok := m.(modules.LoadsStoredState); ok {
			if err := m.Load(ctx); err != nil {
				return fmt.Errorf("module %s: %w", set.ids[i], err)
			}
		}
	}
	return nil
}

// useModules puts set in place of the modules of the config before. Called as
// tellSettings.
func (gw *Gateway) useModules(ctx context.Context, set *moduleSet) {
	gw.tellSettings(ctx, set, gw.Config())
	set.next.Store(nil)
	gw.handover.Lock()
	gw.modules.Store(set)
	set.group.TakeOver()
	gw.handover.Unlock()
	gw.Gate.UseModules(set.gate)
}

// start starts all modules, in the order of their StartSlot.
func (s *moduleSet) start() {
	for slot := range modules.StartSlots() {
		s.startSlot(slot)
	}
}

func (s *moduleSet) startSlot(slot modules.StartSlot) {
	for _, m := range s.running {
		if m.StartSlot() == slot {
			m.Start()
		}
	}
}

func (s *moduleSet) stopSlot(slot modules.StopSlot) {
	for _, m := range s.running {
		if m.StopSlot() == slot {
			m.Stop()
		}
	}
}

// endCalls waits for the calls the modules still answer, until ctx ends. All
// servers end at the same time, so a slow call of one takes no time of another.
func (s *moduleSet) endCalls(ctx context.Context) {
	var servers sync.WaitGroup
	for _, m := range s.running {
		if m, ok := m.(modules.AnswersCalls); ok {
			servers.Go(func() { m.EndCalls(ctx) })
		}
	}
	servers.Wait()
}

// forIntegrationAPI is what the gateway does for the integration API in place of
// features that are no modules yet. TEMPORARY, see modules.ForIntegrationAPI.
func (gw *Gateway) forIntegrationAPI() modules.ForIntegrationAPI {
	return modules.ForIntegrationAPI{
		Exceptions: &modules.ExceptionDeps{List: gw.portalExceptions,
			Create: func(ctx context.Context, req contractapi.ExceptionRequest, keyID, label string) (contractapi.RuleException, error) {
				return gw.createRuleExceptionBy(ctx, req, contractapi.SetByIntegration, keyID, label)
			},
			Remove: gw.removePortalException}}
}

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
	"github.com/deutschland-schild/schild/gateway/internal/core/host_commands"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/feature/agentapi"
	"github.com/deutschland-schild/schild/gateway/internal/feature/allowlist"
	"github.com/deutschland-schild/schild/gateway/internal/feature/audit_log"
	"github.com/deutschland-schild/schild/gateway/internal/feature/behaviour"
	"github.com/deutschland-schild/schild/gateway/internal/feature/bots"
	"github.com/deutschland-schild/schild/gateway/internal/feature/dashboard"
	"github.com/deutschland-schild/schild/gateway/internal/feature/events"
	"github.com/deutschland-schild/schild/gateway/internal/feature/hot_path"
	"github.com/deutschland-schild/schild/gateway/internal/feature/metrics"
	"github.com/deutschland-schild/schild/gateway/internal/feature/monitoring"
	"github.com/deutschland-schild/schild/gateway/internal/feature/storage"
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
	hotPath   hot_path.HotPath
	bots      bots.Bots // the bot catalogue, nil without its module
	rules     waf.Rules // schild.waf, nil without it
	// behaviour is schild.behaviour as the core asks it for its settings, nil without it.
	behaviour behaviour.KeepsSettings
	// metrics is schild.metrics.
	metrics metrics.HasMetrics
	// monitoring is schild.monitoring.
	monitoring monitoring.Monitoring
	// events is schild.events.
	events events.EventLog
	// auditLog is schild.audit_log.
	auditLog audit_log.AuditLog
	// recordsAppliedConfig is told which config came into force.
	recordsAppliedConfig modules.RecordsAppliedConfig
	// allowlist is the one to edit.
	allowlist allowlist.EditsAllowlist
	// dashboard listens for the dashboard.
	dashboard     dashboard.HasListener
	leavesTraffic []modules.LeavesTraffic
	// loadsSiteBlocks are those that change their site blocks while the gateway runs, by ID.
	loadsSiteBlocks    map[string]modules.LoadsSiteBlocks
	takeSettings       []modules.TakesSettings
	pausesChanges      []modules.PausesChangesDuringReload
	hasWebsiteSettings []modules.HasWebsiteSettings
	hasCommands        []host_commands.HasCommands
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

// HotPath is the module of the config that runs. Every config has one: connect refuses
// others.
func (gw *Gateway) HotPath() hot_path.HotPath { return gw.modules.Load().hotPath }

// RunningModules are the modules of the config that runs.
func (gw *Gateway) RunningModules() modules.Others { return gw.modules.Load().running }

// core is what the modules of this gateway get now.
func (gw *Gateway) core() modules.SchildCore { return gw.coreOf(gw.modules.Load()) }

func (gw *Gateway) coreOf(set *moduleSet) modules.SchildCore {
	return modules.SchildCore{Gateway: gw.Identity, Websites: gw.Websites, DataDir: gw.dataDir, Log: gw.log, BotsNow: gw.opts.BotsNow,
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
		ForBehaviour: modules.ForBehaviour{Released: gw.Released, SettingsChanged: gw.noteChangedSettings},
		ForHotPath:   modules.ForHotPath{Resolver: gw.resolver, RulesOff: func() bool { return !gw.rulesOn.Load() }, Summary: gw.addSummary},
		ForCluster:   gw.forCluster(),
		ForAgentAPI:  gw.forAgentAPI(), ForDashboard: gw.forDashboard}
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
		core.Caddyfile = runningCaddyfile{gw: gw, module: id}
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
	// The core needs it too. After connect, whose error names the module that lacks it.
	stored, err := modules.FindRequired[storage.Storage](set.running)
	if err != nil {
		return nil, err
	}
	if err := gw.useStorage(ctx, set, stored, next); err != nil {
		return nil, err
	}
	if err := set.load(ctx); err != nil {
		return nil, err
	}
	return set, nil
}

// connect looks up who does what among the modules that were built: for the core in the
// fields of set, and for the modules that call others. Nobody searches later.
func (set *moduleSet) connect() (err error) {
	if set.hotPath, err = modules.FindRequired[hot_path.HotPath](set.running); err != nil {
		return err
	}
	if set.behaviour, err = modules.FindOrAbsent[behaviour.KeepsSettings](set.running, nil); err != nil {
		return err
	}
	if set.bots, err = modules.FindOrAbsent[bots.Bots](set.running, nil); err != nil {
		return err
	}
	if set.rules, err = modules.FindOrAbsent[waf.Rules](set.running, nil); err != nil {
		return err
	}
	if set.metrics, err = modules.FindOrAbsent(set.running, metrics.NoMetrics); err != nil {
		return err
	}
	if set.monitoring, err = modules.FindOrAbsent(set.running, monitoring.NoMonitoring); err != nil {
		return err
	}
	if set.events, err = modules.FindOrAbsent(set.running, events.NoEventLog); err != nil {
		return err
	}
	if set.auditLog, err = modules.FindOrAbsent(set.running, audit_log.NoAuditLog); err != nil {
		return err
	}
	if set.recordsAppliedConfig, err = modules.FindOrAbsent(set.running, modules.NeverRecordsAppliedConfig); err != nil {
		return err
	}
	if set.allowlist, err = modules.FindOrAbsent(set.running, allowlist.NoAllowlist); err != nil {
		return err
	}
	if set.dashboard, err = modules.FindOrAbsent(set.running, dashboard.NoListener); err != nil {
		return err
	}
	if _, err = modules.FindOrAbsent[agentapi.HasSwitch](set.running, nil); err != nil {
		return err
	}
	if _, err = modules.FindOrAbsent[dashboard.Pages](set.running, nil); err != nil {
		return err
	}
	set.takeSettings = modules.All[modules.TakesSettings](set.running)
	set.pausesChanges = modules.All[modules.PausesChangesDuringReload](set.running)
	set.hasWebsiteSettings = modules.All[modules.HasWebsiteSettings](set.running)
	set.leavesTraffic = modules.All[modules.LeavesTraffic](set.running)
	set.hasCommands = modules.All[host_commands.HasCommands](set.running)
	set.loadsSiteBlocks = map[string]modules.LoadsSiteBlocks{}
	for i, m := range set.running {
		if m, ok := m.(modules.LoadsSiteBlocks); ok {
			set.loadsSiteBlocks[set.ids[i]] = m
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

// loadingSiteBlocks are the IDs of the modules that load other site blocks right now.
func (set *moduleSet) loadingSiteBlocks() []string {
	var ids []string
	for id, m := range set.loadsSiteBlocks {
		if m.LoadingSiteBlocks() {
			ids = append(ids, id)
		}
	}
	return ids
}

// load has the modules read what they have stored, in the order of their StartSlot.
func (set *moduleSet) load(ctx context.Context) error {
	for slot := range modules.StartSlots() {
		for i, m := range set.running {
			if m, ok := m.(modules.LoadsStoredState); ok && set.running[i].StartSlot() == slot {
				if err := m.Load(ctx); err != nil {
					return fmt.Errorf("module %s: %w", set.ids[i], err)
				}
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
	gw.modules.Store(set)
	set.hotPath.TakeOver()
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

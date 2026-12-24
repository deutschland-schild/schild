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

	"github.com/deutschland-schild/schild/contract/config"
	"github.com/deutschland-schild/schild/gateway/internal/core/caddy_config"
	"github.com/deutschland-schild/schild/gateway/internal/core/host_commands"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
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
	factories              map[string]modules.SchildServiceFactory
	running                modules.BuiltModules
	takesRequests          modules.TakesRequests
	providesMetricsHandler modules.ProvidesMetricsHandler
	// recordsAppliedConfig is told which config came into force.
	recordsAppliedConfig modules.RecordsAppliedConfig
	leavesTraffic        []modules.LeavesTraffic
	// loadsSiteBlocks are those that change their site blocks while the gateway runs, by ID.
	loadsSiteBlocks       map[string]modules.LoadsSiteBlocks
	usesSettings          []modules.UsesSettings
	changesSettings       []modules.ChangesSettings
	checksChangedSettings []modules.ChecksChangedSettings
	reloadsOnSignal       []modules.ReloadsOnSignal
	pausesChanges         []modules.PausesChangesDuringReload
	hasWebsiteSettings    []modules.HasWebsiteSettings
	providesHostCommands  []host_commands.ProvidesHostCommands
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

// RunningModules are the modules of the config that runs.
func (gw *Gateway) RunningModules() modules.BuiltModules { return gw.modules.Load().running }

// core is what the modules of this gateway get now.
func (gw *Gateway) core() modules.SchildCore { return gw.coreOf(gw.modules.Load()) }

func (gw *Gateway) coreOf(set *moduleSet) modules.SchildCore {
	return modules.SchildCore{Gateway: gw.Identity, Websites: gw.Websites, DataDir: gw.dataDir, Log: gw.log, BotsNow: gw.opts.BotsNow,
		Started:      gw.started,
		NoListeners:  gw.opts.NoListeners,
		CaddyStorage: gw.caddyStorage, EndProcess: gw.Drain,
		AtConfigEnd: set.atConfigEnd,
		Config: func() *config.Site {
			if next := set.next.Load(); next != nil {
				return next
			}
			return gw.Config()
		},
		UpdateSettings: gw.updateSettings,
		SchildYAML:     gw.schildYAML,
	}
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
	if gw.modules.Load() == nil {
		set.changeSettings(next) // the check of a reload has done it
	}
	if err := set.load(ctx); err != nil {
		return nil, err
	}
	return set, nil
}

// connect looks up who does what among the modules that were built: for the core in the
// fields of set, and for the modules that call others. Nobody searches later.
func (set *moduleSet) connect() (err error) {
	if set.takesRequests, err = set.running.FindOrAbsent(modules.NobodyTakesRequests); err != nil {
		return err
	}
	if set.providesMetricsHandler, err = set.running.FindOrAbsent(modules.NoMetricsHandler); err != nil {
		return err
	}
	if set.recordsAppliedConfig, err = set.running.FindOrAbsent(modules.NeverRecordsAppliedConfig); err != nil {
		return err
	}
	set.usesSettings = set.running.FindAll[modules.UsesSettings]()
	set.changesSettings = set.running.FindAll[modules.ChangesSettings]()
	set.checksChangedSettings = set.running.FindAll[modules.ChecksChangedSettings]()
	set.reloadsOnSignal = set.running.FindAll[modules.ReloadsOnSignal]()
	set.pausesChanges = set.running.FindAll[modules.PausesChangesDuringReload]()
	set.hasWebsiteSettings = set.running.FindAll[modules.HasWebsiteSettings]()
	set.leavesTraffic = set.running.FindAll[modules.LeavesTraffic]()
	set.providesHostCommands = set.running.FindAll[host_commands.ProvidesHostCommands]()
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
	set.takesRequests.TakeOver()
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
		if m, ok := m.(modules.EndsCalls); ok {
			servers.Go(func() { m.EndCalls(ctx) })
		}
	}
	servers.Wait()
}

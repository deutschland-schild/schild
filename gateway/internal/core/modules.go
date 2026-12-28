package core

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"sync"

	"github.com/deutschland-schild/schild/gateway/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/core/caddy_config"
	"github.com/deutschland-schild/schild/gateway/internal/core/host_commands"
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
	factories     map[string]modules.SchildServiceFactory
	running       modules.BuiltModules
	takesRequests modules.TakesRequests
	// recordsAppliedConfig is told which config came into force.
	recordsAppliedConfig modules.RecordsAppliedConfig
	leavesTraffic        []modules.LeavesTraffic
	// loadsSiteBlocks are those that change their site blocks while the gateway runs, by ID.
	loadsSiteBlocks       map[string]modules.LoadsSiteBlocks
	comesIntoForce        []modules.ComesIntoForce
	checksChangedSettings []modules.ChecksChangedSettings
	reloadsOnSignal       []modules.ReloadsOnSignal
	pausesChanges         []modules.PausesChangesDuringReload
	hasWebsiteSettings    []modules.HasWebsiteSettings
	providesHostCommands  []host_commands.ProvidesHostCommands
	// proxies are SchildCore.Proxies.
	proxies modules.ProxiesInFront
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
	caddyfilePath := ""
	if gw.opts.Caddyfile != nil {
		caddyfilePath = gw.opts.Caddyfile.File
	}
	return modules.SchildCore{Gateway: gw.Identity, Websites: gw.Websites, DataDir: gw.dataDir, Log: gw.log,
		Started:      gw.started,
		NoListeners:  gw.opts.NoListeners,
		CaddyStorage: gw.caddyStorage, EndProcess: gw.Drain,
		AtConfigEnd: set.atConfigEnd,
		NodeName:    gw.opts.Settings.NodeName, Profile: gw.opts.Settings.Profile, GatewayMode: gw.opts.Settings.Mode(),
		OwnSites: gw.opts.Caddyfile == nil, CaddyfilePath: caddyfilePath, Proxies: set.proxies,
		SettingsJSON: func() []byte { return gw.settingsOf(gw.modules.Load()).JSON() },
		SitesDigest:  func() string { return gw.ingress.Now().SitesDigest },
	}
}

// makeModules takes the modules of a config through Build, Connect and Load. file is its
// Caddyfile, nil when schild does not know the sites. They do not work yet: useModules puts them to work. After an error none of
// them does, and the modules that run stay as they are.
func (gw *Gateway) makeModules(ctx context.Context, loaded LoadedModules, file *caddy_config.CheckedCaddyfile) (*moduleSet, error) {
	from := loaded.Factories
	if err := caddy_config.CheckModuleListeners(gw.opts.Settings, from); err != nil {
		return nil, err
	}
	set := &moduleSet{ids: slices.Sorted(maps.Keys(from)), factories: from, settings: loaded.Settings, atConfigEnd: loaded.AtConfigEnd}
	set.proxies = gw.opts.ProxiesInFront
	if file != nil {
		set.proxies = file.Proxies
	}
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
	if set.recordsAppliedConfig, err = set.running.FindOrAbsent(modules.NeverRecordsAppliedConfig); err != nil {
		return err
	}
	set.comesIntoForce = set.running.FindAll[modules.ComesIntoForce]()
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

// useModules puts set in place of the modules of the config before. Called with gw.mu held, or
// before anything else runs.
func (gw *Gateway) useModules(ctx context.Context, set *moduleSet) {
	for _, m := range set.comesIntoForce {
		m.ComeIntoForce(ctx)
	}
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

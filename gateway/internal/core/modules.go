package core

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"

	contractapi "github.com/deutschland-schild/schild/contract/agentapi"
	"github.com/deutschland-schild/schild/contract/config"
	"github.com/deutschland-schild/schild/gateway/internal/core/gate"
	"github.com/deutschland-schild/schild/gateway/internal/core/host_commands"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/core/store"
	"github.com/deutschland-schild/schild/gateway/internal/feature/agentapi"
	"github.com/deutschland-schild/schild/gateway/internal/feature/allowlist"
	"github.com/deutschland-schild/schild/gateway/internal/feature/behaviour"
	"github.com/deutschland-schild/schild/gateway/internal/feature/bots"
	group "github.com/deutschland-schild/schild/gateway/internal/feature/cluster"
	"github.com/deutschland-schild/schild/gateway/internal/feature/crawlers"
	"github.com/deutschland-schild/schild/gateway/internal/feature/dashboard"
	"github.com/deutschland-schild/schild/gateway/internal/feature/geo"
	"github.com/deutschland-schild/schild/gateway/internal/feature/humancheck"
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
	// Listed: the config lists its modules, so one that is missing was left out on
	// purpose. Without a list all modules of the build run.
	Listed bool
	// AtConfigEnd is SchildCore.AtConfigEnd. Who loaded the modules knows when their
	// config ends.
	AtConfigEnd func(f func() error)
}

// moduleSet are the modules of one config. A reload makes a new set, and puts
// it in the place of the old one when Caddy has started the config.
type moduleSet struct {
	ids     []string
	running modules.Others
	gate    gate.Modules // those the gate asks
	bots    bots.Bots    // the bot catalogue, nil without its module
	rules   waf.Rules    // schild.waf, nil without it
	// monitoring is schild.monitoring, nil without it.
	monitoring monitoring.Monitoring
	// takeEvents are those of running that want events (module_listeners.go).
	takeEvents []modules.EventLogObserver
	// allowlist is the one to edit, nil without schild.allowlist: no address is an own one then.
	allowlist allowlist.EditsAllowlist
	// dashboard listens for the dashboard, nil without schild.dashboard.
	dashboard dashboard.HasListener
	// group is the module that shares with the other gateways, nil without schild.cluster.
	group group.HasGroup
	// caddyfile changes the Caddyfile while the gateway runs, nil without schild.dynamic_routes.
	caddyfile          modules.ChangesCaddyfile
	takeSettings       []modules.TakesSettings
	locksWebsites      []modules.LocksWebsites
	hasWebsiteSettings []modules.HasWebsiteSettings
	hasCommands        []host_commands.HasCommands
	// groupJobs are the jobs that only one gateway of a group does, by their name.
	groupJobs map[string]modules.GroupJob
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
	return modules.SchildCore{Store: gw.Store, Audit: gw.Audit, Events: gw.Events, Sites: gw.Sites, Metrics: gw.Metrics, DataDir: gw.dataDir, Log: gw.log, BotsNow: gw.opts.BotsNow,
		InGroup: gw.groupNodeID != "", GroupHashKey: gw.groupHashKey,
		Caddyfile: runningCaddyfile{gw},
		Started:   gw.started, Loop: gw.moduleLoop,
		Listen:      gw.opts.Listen,
		AtConfigEnd: set.atConfigEnd,
		Services:    func() []modules.SchildService { return set.running },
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

// makeModules makes the modules of a config with the settings next. They do
// not work yet: useModules puts them to work.
func (gw *Gateway) makeModules(ctx context.Context, loaded LoadedModules, next *config.Site) (*moduleSet, error) {
	from := loaded.Factories
	if err := gw.checkModules(ctx, loaded, next); err != nil {
		return nil, err
	}
	set := &moduleSet{ids: slices.Sorted(maps.Keys(from)), settings: loaded.Settings, atConfigEnd: loaded.AtConfigEnd}
	set.next.Store(next)
	core := gw.coreOf(set)
	for _, id := range set.ids {
		m, err := from[id].Build(ctx, core)
		if err != nil {
			return nil, fmt.Errorf("module %s: %w", id, err)
		}
		set.running = append(set.running, m)
	}
	if err := set.connect(); err != nil {
		return nil, err
	}
	if set.rules == nil {
		gw.log.Warn("the Caddy config leaves out the module " + wafModule + ": no request is inspected for attacks")
	}
	if set.gate.Behaviour == nil {
		gw.log.Warn("the Caddy config leaves out the module " + behaviourModule + ": no behaviour rule, no rate limit and no block of a client works")
	}
	return set, nil
}

// connect looks up who does what among the modules that were built: for the core in the
// fields of set, and for the modules that call others. Nobody searches later.
func (set *moduleSet) connect() (err error) {
	set.gate.Guards = modules.All[modules.Guard](set.running)
	if set.gate.Crawlers, _, err = modules.Find[crawlers.CrawlerControl](set.running); err != nil {
		return err
	}
	if set.gate.Geo, _, err = modules.Find[geo.Geo](set.running); err != nil {
		return err
	}
	if set.gate.HumanCheck, _, err = modules.Find[humancheck.HumanCheck](set.running); err != nil {
		return err
	}
	if set.gate.Allowlist, _, err = modules.Find[allowlist.Allowlist](set.running); err != nil {
		return err
	}
	if set.gate.Behaviour, _, err = modules.Find[behaviour.Behaviour](set.running); err != nil {
		return err
	}
	if set.bots, _, err = modules.Find[bots.Bots](set.running); err != nil {
		return err
	}
	set.gate.Bots = set.bots
	if set.rules, _, err = modules.Find[waf.Rules](set.running); err != nil {
		return err
	}
	if set.rules != nil { // a nil pointer is no nil interface
		set.gate.WAF = set.rules
	}
	if set.monitoring, _, err = modules.Find[monitoring.Monitoring](set.running); err != nil {
		return err
	}
	if set.monitoring != nil {
		if n := set.monitoring.Numbers(); n != nil {
			set.gate.Monitoring = n
		}
	}
	if set.allowlist, _, err = modules.Find[allowlist.EditsAllowlist](set.running); err != nil {
		return err
	}
	if set.dashboard, _, err = modules.Find[dashboard.HasListener](set.running); err != nil {
		return err
	}
	if set.group, _, err = modules.Find[group.HasGroup](set.running); err != nil {
		return err
	}
	if set.caddyfile, _, err = modules.Find[modules.ChangesCaddyfile](set.running); err != nil {
		return err
	}
	if _, _, err = modules.Find[agentapi.HasSwitch](set.running); err != nil {
		return err
	}
	if _, _, err = modules.Find[dashboard.Pages](set.running); err != nil {
		return err
	}
	set.takeEvents = modules.All[modules.EventLogObserver](set.running)
	set.takeSettings = modules.All[modules.TakesSettings](set.running)
	set.locksWebsites = modules.All[modules.LocksWebsites](set.running)
	set.hasWebsiteSettings = modules.All[modules.HasWebsiteSettings](set.running)
	set.hasCommands = modules.All[host_commands.HasCommands](set.running)
	set.groupJobs = map[string]modules.GroupJob{}
	for _, m := range modules.All[modules.HasGroupJobs](set.running) {
		for _, j := range m.GroupJobs() {
			set.groupJobs[j.Name] = j
		}
	}
	for _, m := range modules.All[modules.ConnectsToOthers](set.running) {
		if err := m.Connect(set.running); err != nil {
			return err
		}
	}
	return nil
}

// checkModules refuses a build that lacks a module somebody relies on: next, the
// settings of the config (nil: those that run), or what is stored.
func (gw *Gateway) checkModules(ctx context.Context, loaded LoadedModules, next *config.Site) error {
	from := loaded.Factories
	if next == nil {
		next = gw.Config()
	}
	return cmp.Or(
		gw.checkLockModule(ctx, from),
		checkRoutesModule(gw.dataDir, from),
		gw.checkRulesModule(ctx, loaded),
		gw.checkBehaviourModule(ctx, loaded),
		gw.checkAgentModule(ctx, from),
		CheckModuleListeners(next, from),
		gw.checkWebsiteBlocks(ctx, from),
	)
}

// useModules puts set in place of the modules of the config before. Called as
// tellSettings.
func (gw *Gateway) useModules(ctx context.Context, set *moduleSet) {
	gw.tellSettings(ctx, set, gw.Config())
	set.next.Store(nil)
	gw.handover.Lock()
	gw.modules.Store(set)
	if set.group != nil {
		set.group.TakeOver()
	}
	gw.handover.Unlock()
	gw.Gate.UseModules(set.gate)
}

// checkSameModules refuses a reload that changes which modules run.
//
// TEMPORARY: the group asks for the values of the modules once, at the start
// (RFC-0153, phase 4).
func (gw *Gateway) checkSameModules(from map[string]modules.SchildServiceFactory) error {
	now, next := gw.modules.Load().ids, slices.Sorted(maps.Keys(from))
	if slices.Equal(now, next) {
		return nil
	}
	return fmt.Errorf("a reload cannot change which modules run yet (now %s, then %s): restart schild to apply it, or take the change back", strings.Join(now, ", "), strings.Join(next, ", "))
}

// The access locks in schild.db, as feature/accesslock stores them. The core
// knows them by name, because a build without the module must not serve a
// locked website.
const (
	locksKey    = "access_protections_v1"
	locksModule = "schild.accesslock"
)

// checkLockModule refuses to start a gateway that has locks stored and no
// module that enforces them (RFC-0153, AC-11).
func (gw *Gateway) checkLockModule(ctx context.Context, from map[string]modules.SchildServiceFactory) error {
	if from[locksModule] != nil {
		return nil
	}
	raw, err := gw.Store.Get(ctx, locksKey)
	if errors.Is(err, store.ErrNotFound) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("access locks: %w", err)
	}
	var st struct {
		Entries     map[string]json.RawMessage `json:"entries"`
		Maintenance map[string]json.RawMessage `json:"maintenance"`
	}
	if err := json.Unmarshal(raw, &st); err != nil {
		return fmt.Errorf("access locks: %w", err)
	}
	locked := slices.AppendSeq(slices.Collect(maps.Keys(st.Entries)), maps.Keys(st.Maintenance))
	if len(locked) == 0 {
		return nil
	}
	slices.Sort(locked)
	return fmt.Errorf("the access lock or the maintenance mode is on for %s, and the module %s is not loaded, so nothing would enforce it: build Caddy with github.com/deutschland-schild/schild/gateway/caddyplugin/standard, name the module if the Caddy config lists its modules, or end the locks with a build that has the module (schild lock off WEBSITE)", strings.Join(slices.Compact(locked), ", "), locksModule)
}

// The routes in the data directory, as feature/dynamic_routes stores them. The
// core knows the file by name for the same reason as the locks: without the
// module their websites would be gone without a word.
const (
	routesFile   = "routes.json"
	routesModule = "schild.dynamic_routes"
)

// checkRoutesModule refuses to start a gateway that has routes stored and no
// module that serves them.
func checkRoutesModule(dataDir string, from map[string]modules.SchildServiceFactory) error {
	if from[routesModule] != nil {
		return nil
	}
	path := filepath.Join(dataDir, routesFile)
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("routes: %w", err)
	}
	var rows []struct {
		ID    string   `json:"id"`
		Hosts []string `json:"hosts"`
	}
	if err := json.Unmarshal(raw, &rows); err != nil {
		return fmt.Errorf("routes: %s: %w", path, err)
	}
	if len(rows) == 0 {
		return nil
	}
	var names []string
	for _, r := range rows {
		names = append(names, fmt.Sprintf("%s (route %s)", strings.Join(r.Hosts, ", "), r.ID))
	}
	return fmt.Errorf("%s holds websites that were added while the gateway ran: %s. The module %s is not loaded, so nothing would serve them: build Caddy with github.com/deutschland-schild/schild/gateway/caddyplugin/standard, name the module if the Caddy config lists its modules, or move the file away to run without these websites", path, strings.Join(names, "; "), routesModule)
}

func (s *moduleSet) start() {
	for _, m := range s.running {
		m.Start()
	}
}

func (s *moduleSet) stop() {
	s.stopOthers()
	s.stopListeners()
	s.stopMonitoring()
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

// stopOthers stops the modules that do not listen, stopListeners those that
// take events or requests, and stopMonitoring the one that counts. When the
// gateway ends, events are still written after the first, and everything else
// has ended before the last: it closes the files the numbers go to.
func (s *moduleSet) stopOthers() {
	for _, m := range s.running {
		if _, counts := m.(monitoring.Monitoring); !counts && !listens(m) {
			m.Stop()
		}
	}
}

func (s *moduleSet) stopListeners() {
	for _, m := range s.running {
		if listens(m) {
			m.Stop()
		}
	}
}

func (s *moduleSet) stopMonitoring() {
	for _, m := range s.running {
		if _, counts := m.(monitoring.Monitoring); counts {
			m.Stop()
		}
	}
}

func listens(m modules.SchildService) bool {
	_, events := m.(modules.EventLogObserver)
	_, requests := m.(monitoring.RequestObserver)
	return events || requests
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

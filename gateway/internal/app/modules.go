package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"

	contractapi "github.com/deutschland-schild/schild/contract/agentapi"
	"github.com/deutschland-schild/schild/contract/config"
	"github.com/deutschland-schild/schild/gateway/internal/core/gate"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/core/ratelog"
	"github.com/deutschland-schild/schild/gateway/internal/core/store"
	"github.com/deutschland-schild/schild/gateway/internal/feature/dashboard"
	"github.com/deutschland-schild/schild/gateway/internal/feature/monitoring"
)

// LoadedModules are the modules Caddy loaded for one config.
type LoadedModules struct {
	Factories map[string]modules.SchildServiceFactory // by their ID in Caddy
	// AtConfigEnd is SchildCore.AtConfigEnd. Who loaded the modules knows when their
	// config ends.
	AtConfigEnd func(f func() error)
}

// moduleSet are the modules of one config. A reload makes a new set, and puts
// it in the place of the old one when Caddy has started the config.
type moduleSet struct {
	ids     []string
	running []modules.SchildService
	gate    gate.Modules  // those the gate asks
	bots    modules.Bots  // the bot catalogue, nil without its module
	rules   modules.Rules // schild.waf, nil without it
	// monitoring is schild.monitoring, nil without it.
	monitoring modules.Monitoring
	// takeEvents are those of running that want events (module_listeners.go).
	takeEvents []modules.EventLogObserver
	// next are the settings of the config while it does not run yet.
	next atomic.Pointer[config.Site]
	// atConfigEnd is LoadedModules.AtConfigEnd.
	atConfigEnd func(f func() error)
}

// core is what the modules of this gateway get now.
func (a *App) core() modules.SchildCore { return a.coreOf(a.modules.Load()) }

func (a *App) coreOf(set *moduleSet) modules.SchildCore {
	return modules.SchildCore{Store: a.Store, Audit: a.Audit, Events: a.Events, Sites: a.Sites, Metrics: a.Metrics, DataDir: a.dataDir, Log: a.log, BotsNow: a.opts.BotsNow,
		InGroup: a.groupNodeID != "", GroupRoutes: a.groupRoutes, GroupRecords: a.groupRecords, GroupHashKey: a.groupHashKey,
		Caddyfile: runningCaddyfile{a},
		Started:   a.started, Loop: a.moduleLoop,
		Listen:      a.opts.Listen,
		AtConfigEnd: set.atConfigEnd,
		Services:    func() []modules.SchildService { return set.running },
		Config: func() *config.Site {
			if next := set.next.Load(); next != nil {
				return next
			}
			return a.Config()
		},
		ForIntegrationAPI: a.forIntegrationAPI(), ForWAF: a.forWAF(),
		ForBehaviour: modules.ForBehaviour{Released: a.Gate.Exceptions, Incident: a.Gate.QueueIncident}, ForMonitoring: a.forMonitoring(),
		ForAgentAPI: a.forAgentAPI()}
}

// makeModules makes the modules of a config with the settings next. They do
// not work yet: useModules puts them to work.
func (a *App) makeModules(ctx context.Context, loaded LoadedModules, next *config.Site) (*moduleSet, error) {
	from := loaded.Factories
	if err := a.checkLockModule(ctx, from); err != nil {
		return nil, err
	}
	if err := checkRoutesModule(a.dataDir, from); err != nil {
		return nil, err
	}
	cfg := next
	if cfg == nil {
		cfg = a.Config()
	}
	if err := CheckRulesModule(cfg, from); err != nil {
		return nil, err
	}
	if err := CheckBehaviourModule(cfg, from); err != nil {
		return nil, err
	}
	if err := a.checkAgentModule(ctx, cfg, from); err != nil {
		return nil, err
	}
	if err := a.checkWebsiteBlocks(ctx, from); err != nil {
		return nil, err
	}
	set := &moduleSet{ids: slices.Sorted(maps.Keys(from)), atConfigEnd: loaded.AtConfigEnd}
	set.next.Store(next)
	core := a.coreOf(set)
	for _, id := range set.ids {
		m, err := from[id].Build(ctx, core)
		if err != nil {
			return nil, fmt.Errorf("module %s: %w", id, err)
		}
		set.running = append(set.running, m)
	}
	var err error
	set.gate.Guards = modules.All[modules.Guard](core)
	if set.gate.Crawlers, _, err = modules.Find[modules.CrawlerControl](core); err != nil {
		return nil, err
	}
	if set.gate.Geo, _, err = modules.Find[modules.Geo](core); err != nil {
		return nil, err
	}
	if set.gate.HumanCheck, _, err = modules.Find[modules.HumanCheck](core); err != nil {
		return nil, err
	}
	if set.gate.Allowlist, _, err = modules.Find[modules.Allowlist](core); err != nil {
		return nil, err
	}
	if set.gate.Behaviour, _, err = modules.Find[modules.Behaviour](core); err != nil {
		return nil, err
	}
	if set.bots, _, err = modules.Find[modules.Bots](core); err != nil {
		return nil, err
	}
	set.gate.Bots = set.bots
	if set.rules, _, err = modules.Find[modules.Rules](core); err != nil {
		return nil, err
	}
	if set.rules != nil { // a nil pointer is no nil interface
		set.gate.WAF = set.rules
	}
	if set.monitoring, _, err = modules.Find[modules.Monitoring](core); err != nil {
		return nil, err
	}
	if set.monitoring != nil {
		if n := set.monitoring.Numbers(); n != nil {
			set.gate.Monitoring = n
		}
	}
	if _, _, err = modules.Find[dashboard.SwitchesAgentAPI](core); err != nil {
		return nil, err
	}
	set.takeEvents = modules.All[modules.EventLogObserver](core)
	return set, nil
}

// useModules puts set in place of the modules of the config before. Called as
// tellSettings.
func (a *App) useModules(ctx context.Context, set *moduleSet) {
	a.tellSettings(ctx, set, a.Config())
	set.next.Store(nil)
	a.handover.Lock()
	a.modules.Store(set)
	a.handover.Unlock()
	a.Gate.UseModules(set.gate)
}

// checkSameModules refuses a reload that changes which modules run.
//
// TEMPORARY: the dashboard and the group ask for the routes and
// the values of the modules once, at the start (RFC-0153, phase 4).
func (a *App) checkSameModules(from map[string]modules.SchildServiceFactory) error {
	now, next := a.modules.Load().ids, slices.Sorted(maps.Keys(from))
	if slices.Equal(now, next) {
		return nil
	}
	return fmt.Errorf("a reload cannot change which modules run yet (now %s, then %s): restart schild to apply it, or take the change back", strings.Join(now, ", "), strings.Join(next, ", "))
}

// dashboardRoutes are the routes the modules bring now. TEMPORARY: the dashboard
// collects them itself once it is a module.
func (a *App) dashboardRoutes() []dashboard.Route {
	var out []dashboard.Route
	for _, m := range modules.All[dashboard.HasRoutes](a.core()) {
		out = append(out, m.DashboardRoutes()...)
	}
	return out
}

// serversSummary is the Server card of the overview. TEMPORARY, as
// dashboardRoutes.
func (a *App) serversSummary(ctx context.Context) *dashboard.ServersSummary {
	m, ok, err := modules.Find[dashboard.HasServers](a.core())
	if err != nil {
		ratelog.Error(a.log, "server card", "err", err)
	}
	if !ok {
		return nil
	}
	return m.ServersSummary(ctx)
}

// hostReports is the module with the reports of the server check now; ok is
// false in a build without it.
func (a *App) hostReports() (m modules.HostReports, ok bool) {
	m, ok, err := modules.Find[modules.HostReports](a.core())
	if err != nil {
		ratelog.Error(a.log, "server check", "err", err)
	}
	return m, ok
}

// sharedValues are the values the modules share with the group. A reload makes
// the modules anew, so a value asks the module that runs when it is taken.
func (a *App) sharedValues() []modules.SharedValue {
	var out []modules.SharedValue
	for _, m := range modules.All[modules.HasSharedValues](a.core()) {
		out = append(out, m.SharedValues()...)
	}
	return out
}

func (a *App) takeModuleValue(key string) func(ctx context.Context, old, value []byte) error {
	return func(ctx context.Context, old, value []byte) error {
		for _, v := range a.sharedValues() {
			if v.Key == key {
				return v.Take(ctx, old, value)
			}
		}
		return fmt.Errorf("no module takes %s", key)
	}
}

// followSharedKeys hands a value that another gateway of the group changed to the
// module that runs then. Called once: a reload keeps which modules there are.
func (a *App) followSharedKeys() {
	for _, m := range modules.All[modules.FollowsSharedKey](a.core()) {
		key := m.SharedKey()
		a.OnSharedKey(key, func(ctx context.Context, value []byte) {
			for _, m := range modules.All[modules.FollowsSharedKey](a.core()) {
				if m.SharedKey() == key {
					m.FollowShared(ctx, value)
				}
			}
		})
	}
}

// groupJobs are the jobs of the modules that run now, by their name.
func (a *App) groupJobs() map[string]modules.GroupJob {
	out := map[string]modules.GroupJob{}
	for _, m := range modules.All[modules.HasGroupJobs](a.core()) {
		for _, j := range m.GroupJobs() {
			out[j.Name] = j
		}
	}
	return out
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
func (a *App) checkLockModule(ctx context.Context, from map[string]modules.SchildServiceFactory) error {
	if from[locksModule] != nil {
		return nil
	}
	raw, err := a.Store.Get(ctx, locksKey)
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

// stopOthers stops the modules that do not listen, stopListeners those that
// take events or requests, and stopMonitoring the one that counts. When the
// gateway ends, events are still written after the first, and everything else
// has ended before the last: it closes the files the numbers go to.
func (s *moduleSet) stopOthers() {
	for _, m := range s.running {
		if _, counts := m.(modules.Monitoring); !counts && !listens(m) {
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
		if _, counts := m.(modules.Monitoring); counts {
			m.Stop()
		}
	}
}

func listens(m modules.SchildService) bool {
	_, events := m.(modules.EventLogObserver)
	_, requests := m.(monitoring.RequestObserver)
	return events || requests
}

// forIntegrationAPI is what the app does for the integration API in place of
// features that are no modules yet. TEMPORARY, see modules.ForIntegrationAPI.
func (a *App) forIntegrationAPI() modules.ForIntegrationAPI {
	return modules.ForIntegrationAPI{Website: a.Dashboard.WebsiteDetail,
		Exceptions: &modules.ExceptionDeps{List: a.portalExceptions,
			Create: func(ctx context.Context, req contractapi.ExceptionRequest, keyID, label string) (contractapi.RuleException, error) {
				return a.createRuleExceptionBy(ctx, req, contractapi.SetByIntegration, keyID, label)
			},
			Remove: a.removePortalException}}
}

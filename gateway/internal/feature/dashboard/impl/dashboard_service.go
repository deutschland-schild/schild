package impl

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/netip"
	"sync"
	"time"

	"github.com/deutschland-schild/schild/contract/config"
	"github.com/deutschland-schild/schild/contract/events"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/feature/agentapi"
	"github.com/deutschland-schild/schild/gateway/internal/feature/allowlist"
	"github.com/deutschland-schild/schild/gateway/internal/feature/audit_log"
	"github.com/deutschland-schild/schild/gateway/internal/feature/behaviour"
	"github.com/deutschland-schild/schild/gateway/internal/feature/bots"
	"github.com/deutschland-schild/schild/gateway/internal/feature/cluster"
	"github.com/deutschland-schild/schild/gateway/internal/feature/dashboard"
	dashboardconfig "github.com/deutschland-schild/schild/gateway/internal/feature/dashboard/config"
	"github.com/deutschland-schild/schild/gateway/internal/feature/dashboard/impl/dashboard_access"
	"github.com/deutschland-schild/schild/gateway/internal/feature/dashboard/impl/stored_accounts"
	event_log "github.com/deutschland-schild/schild/gateway/internal/feature/events"
	"github.com/deutschland-schild/schild/gateway/internal/feature/geo"
	"github.com/deutschland-schild/schild/gateway/internal/feature/hot_path"
	"github.com/deutschland-schild/schild/gateway/internal/feature/monitoring"
	"github.com/deutschland-schild/schild/gateway/internal/feature/monitoring/reqring"
	"github.com/deutschland-schild/schild/gateway/internal/feature/released_clients"
	"github.com/deutschland-schild/schild/gateway/internal/feature/servercheck"
	"github.com/deutschland-schild/schild/gateway/internal/feature/storage"
	"github.com/deutschland-schild/schild/gateway/internal/feature/storage/store"
	"github.com/deutschland-schild/schild/gateway/internal/feature/waf"
	"github.com/deutschland-schild/schild/gateway/internal/feature/waf/ruleset"
	"github.com/deutschland-schild/schild/gateway/internal/lib/own_listener"
)

// DashboardService is the dashboard of one config:
//
//   - NewDashboardService binds the address, so one it cannot have refuses the config
//   - Start serves the pages and the API on it
//   - Stop ends that. Calls on their way get their answer
//
// Switched off (enabled false) it does not listen, and still answers what the agent API
// and the integration API ask of it (dashboard.Pages).
type DashboardService struct {
	// dependencies
	core   modules.SchildCore
	config func() *config.Site
	log    *slog.Logger
	// settings are those of this config; the zero value in tests of a part.
	settings        dashboardconfig.DashboardConfig
	runningWebsites func() *modules.WebsitesOfConfig
	startedAt       time.Time // of the gateway, not of this config
	// listenAddress is settings.Listen; its host passes the check of the host name
	// (FEAT-12).
	listenAddress string
	testClock     func() time.Time // nil: time.Now

	// instantiated
	listener *dashboardListener // nil: the dashboard does not listen

	// Of other modules, from Connect. store is schild.db. monitor and requestRing are nil without a monitoring
	// that counts, group on a gateway without one. RuleRepositories, bots, blocks, rules,
	// wafRules and agentAPI are nil in a build without the module.
	storage          storage.Storage
	store            *store.Store
	accounts         *stored_accounts.StoredAccounts
	events           event_log.EventLog
	audit            audit_log.AuditLog
	monitor          monitoring.Monitor // nil answers 409 monitoring_off
	requestRing      reqring.Requests   // nil answers 409 requests_off
	RuleExceptions   ruleset.RuleExceptions
	RuleRepositories ruleset.RuleRepositories // nil answers 404
	bots             bots.Bots
	geo              geo.Geo
	blocks           behaviour.Blocks
	rules            behaviour.Rules
	wafRules         waf.Rules
	inspections      waf.Inspections
	hotPath          hot_path.HotPath
	allowlist        allowlist.EditsAllowlist
	releasedClients  released_clients.EditsReleasedClients
	agentAPI         agentapi.HasSwitch
	servers          servercheck.HasServers
	group            cluster.Group
	// endpoints are of the modules that add operations to the dashboard.
	endpoints []dashboard.ProvidesDashboardEndpoints

	// GeoOf looks up an address for createBlock (FEAT-10): the net class of a
	// shared one needs a confirmation.
	GeoOf func(ip netip.Addr) events.Geo
	// streamCheckInterval is the time between two keep-alives of an open stream,
	// which also check its session again. 0: 15 s.
	streamCheckInterval time.Duration

	// state
	state          *DashboardState
	falsePositives falsePositiveCache
	stopOnce       sync.Once
	stopping       chan struct{} // closed by EndCalls or Stop
}

// DashboardState is what a reload must not lose: the setup code, the attempts to log in,
// the password checks that run, and since when each reason of the overview holds.
// During a reload two configs work on it. The sessions lie in schild.db.
type DashboardState struct {
	// setupCode is there while nobody has a password. Load of the first config fills it.
	setupCode     *dashboard_access.SetupCodeState
	loadSetupCode sync.Once
	// logSetupCode: only the start of the gateway logs the code, no reload.
	logSetupCode sync.Once

	lock         sync.Mutex           // of both maps
	reasonsSince map[string]time.Time // by the code of the reason
	// attempts to give a password or the setup code, by the key of takeAttempt: failed
	// ones and those still being checked.
	attempts map[string][]time.Time
	// passwordChecks has room for those that run at once (maxPasswordChecks).
	passwordChecks chan struct{}
}

// NewDashboardService binds the address and serves nothing yet. A config that is refused
// afterwards gives it back with Discard.
func NewDashboardService(settings dashboardconfig.DashboardConfig, c modules.SchildCore, state *DashboardState) (*DashboardService, error) {
	listener := ListenerOf(settings)
	s := &DashboardService{core: c, config: c.Config, log: c.Log, settings: settings,
		RuleExceptions: ruleset.NoRuleExceptions, runningWebsites: c.Websites, startedAt: c.Started, listenAddress: listener.Address,
		state: state, stopping: make(chan struct{})}
	s.GeoOf = s.lookUpGeo
	if listener.Enabled && !c.NoListeners {
		var err error
		if s.listener, err = listenDashboard(listener, c.Log); err != nil {
			return nil, err
		}
	}
	return s, nil
}

func NewDashboardState() *DashboardState {
	return &DashboardState{setupCode: new(dashboard_access.SetupCodeState), reasonsSince: map[string]time.Time{}, attempts: map[string][]time.Time{}, passwordChecks: make(chan struct{}, maxPasswordChecks)}
}

func (s *DashboardService) Connect(others modules.Others) error {
	var err error
	if s.storage, err = modules.FindRequired[storage.Storage](others); err != nil {
		return err
	}
	s.store = s.storage.Database()
	s.accounts = stored_accounts.NewStoredAccounts(s.store)
	errs := make([]error, 17)
	var counting monitoring.Monitoring
	counting, errs[0] = modules.FindOrAbsent(others, monitoring.NoMonitoring)
	s.monitor, s.requestRing = counting.Numbers(), counting.Requests()
	var member cluster.HasGroup
	member, errs[1] = modules.FindOrAbsent(others, cluster.Alone)
	s.group = member.Group()
	s.RuleRepositories, errs[2] = modules.FindOrAbsent[ruleset.RuleRepositories](others, nil)
	s.bots, errs[3] = modules.FindOrAbsent[bots.Bots](others, nil)
	s.geo, errs[4] = modules.FindOrAbsent(others, geo.NoGeo)
	s.blocks, errs[5] = modules.FindOrAbsent[behaviour.Blocks](others, nil)
	s.rules, errs[6] = modules.FindOrAbsent[behaviour.Rules](others, nil)
	s.wafRules, errs[7] = modules.FindOrAbsent[waf.Rules](others, nil)
	s.allowlist, errs[8] = modules.FindOrAbsent(others, allowlist.NoAllowlist)
	s.agentAPI, errs[9] = modules.FindOrAbsent[agentapi.HasSwitch](others, nil)
	s.servers, errs[10] = modules.FindOrAbsent(others, servercheck.NoServers)
	s.hotPath, errs[11] = modules.FindRequired[hot_path.HotPath](others)
	s.inspections, errs[12] = modules.FindOrAbsent(others, waf.NoInspections)
	s.events, errs[13] = modules.FindOrAbsent(others, event_log.NoEventLog)
	s.audit, errs[14] = modules.FindOrAbsent(others, audit_log.NoAuditLog(s.store))
	s.RuleExceptions, errs[15] = modules.FindOrAbsent(others, ruleset.NoRuleExceptions)
	s.releasedClients, errs[16] = modules.FindOrAbsent(others, released_clients.NoReleasedClients)
	s.endpoints = modules.All[dashboard.ProvidesDashboardEndpoints](others)
	return errors.Join(errs...)
}

// Load makes the setup code when nobody has a password yet.
func (s *DashboardService) Load(ctx context.Context) error {
	s.state.loadSetupCode.Do(func() { s.state.setupCode.Load(ctx, s.accounts) })
	return nil
}

func (s *DashboardService) lookUpGeo(ip netip.Addr) events.Geo {
	g := s.geo.Lookup(ip)
	return events.Geo{Country: g.Country, ASN: g.ASN, ASOrg: g.ASOrg, NetClass: g.NetClass}
}

func (s *DashboardService) now() time.Time {
	if s.testClock != nil {
		return s.testClock().UTC()
	}
	return time.Now().UTC()
}

// Listener is what the settings of this config say, also while the dashboard is off.
func (s *DashboardService) Listener() dashboard.Listener { return ListenerOf(s.settings) }

func (*DashboardService) StartSlot() modules.StartSlot { return modules.StartSlotFeatures }

func (*DashboardService) StopSlot() modules.StopSlot { return modules.StopSlotFeatures }

func (s *DashboardService) Start() {
	s.state.logSetupCode.Do(s.tellSetupCode)
	listener := s.listener
	if listener == nil {
		return
	}
	dashboard.WarnExposed(s.log, s.Listener())
	listener.server = &http.Server{Addr: s.listenAddress, Handler: s.Handler(), ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 2 * time.Minute}
	go func() {
		err := listener.server.Serve(listener.bound)
		select {
		case <-s.stopping:
			return
		default:
		}
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			s.log.Error("listener stopped (request handling is not affected)", "listener", "dashboard", "addr", s.listenAddress, "err", err)
		}
	}()
}

// EndCalls waits for the calls that run, until ctx ends. The live streams end at once.
func (s *DashboardService) EndCalls(ctx context.Context) {
	s.endStreams()
	if listener := s.listener; listener != nil && listener.server != nil {
		_ = listener.server.Shutdown(ctx)
	}
}

// Stop ends the listener. Calls on their way get their answer; the live streams
// end, and the browser opens them again.
func (s *DashboardService) Stop() {
	s.endStreams()
	if listener := s.listener; listener != nil && listener.server != nil {
		own_listener.StopServer(listener.bound, listener.server)
	}
}

func (s *DashboardService) endStreams() { s.stopOnce.Do(func() { close(s.stopping) }) }

// Discard gives back the address of a config that was refused before Start. After
// Start it does nothing.
func (s *DashboardService) Discard() {
	if listener := s.listener; listener != nil && listener.server == nil {
		_ = listener.bound.Close()
	}
}

// Destruct has nothing to close. A StatePool takes only states that have it.
func (*DashboardState) Destruct() error { return nil }

var (
	_ modules.SchildService    = (*DashboardService)(nil)
	_ dashboard.Pages          = (*DashboardService)(nil)
	_ dashboard.HasListener    = (*DashboardService)(nil)
	_ modules.ConnectsToOthers = (*DashboardService)(nil)
	_ modules.LoadsStoredState = (*DashboardService)(nil)
	_ modules.AnswersCalls     = (*DashboardService)(nil)
	_ cluster.HasSharedTables  = (*DashboardService)(nil)
)

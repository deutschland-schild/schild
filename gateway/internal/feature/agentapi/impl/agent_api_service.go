package impl

import (
	"context"
	"crypto/rand"
	"errors"
	"log/slog"
	"net/http"
	"sync"
	"time"

	"github.com/deutschland-schild/schild/contract/config"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/feature/agentapi"
	agent_config "github.com/deutschland-schild/schild/gateway/internal/feature/agentapi/config"
	"github.com/deutschland-schild/schild/gateway/internal/feature/allowlist"
	"github.com/deutschland-schild/schild/gateway/internal/feature/audit_log"
	"github.com/deutschland-schild/schild/gateway/internal/feature/behaviour"
	"github.com/deutschland-schild/schild/gateway/internal/feature/bots"
	"github.com/deutschland-schild/schild/gateway/internal/feature/cluster"
	"github.com/deutschland-schild/schild/gateway/internal/feature/dashboard"
	"github.com/deutschland-schild/schild/gateway/internal/feature/events"
	"github.com/deutschland-schild/schild/gateway/internal/feature/geo"
	"github.com/deutschland-schild/schild/gateway/internal/feature/hot_path"
	"github.com/deutschland-schild/schild/gateway/internal/feature/monitoring"
	"github.com/deutschland-schild/schild/gateway/internal/feature/monitoring/reqring"
	"github.com/deutschland-schild/schild/gateway/internal/feature/released_clients"
	"github.com/deutschland-schild/schild/gateway/internal/feature/storage"
	"github.com/deutschland-schild/schild/gateway/internal/feature/storage/store"
	"github.com/deutschland-schild/schild/gateway/internal/feature/waf"
	"github.com/deutschland-schild/schild/gateway/internal/feature/waf/ruleset"
	"github.com/deutschland-schild/schild/gateway/internal/lib/background_loops"
	"github.com/deutschland-schild/schild/gateway/internal/lib/own_listener"
)

const prefix = "/agent/v0"

// AgentAPIService is the agent API of one config:
//
//   - NewAgentAPIService opens nothing
//   - Start opens the listener while the switch is on
//   - EndCalls and Stop end what waits for something new, and let the others answer
//
// A reload makes a new one. What it must not lose lies in AgentAPIState.
type AgentAPIService struct {
	// dependencies
	apiConfig       agent_config.AgentAPIConfig // the settings of this API, config those of schild.yaml
	core            modules.SchildCore
	runningWebsites func() *modules.WebsitesOfConfig
	config          func() *config.Site
	log             *slog.Logger

	// instantiated
	Blocks   *blockDependencies
	Firewall *firewallHandoff
	probe    *probeDependencies

	// instantiated by prepareRoutes
	prepareOnce  sync.Once
	mux          *http.ServeMux
	writes       *writeTable
	pseudonymKey []byte

	// Of other modules, from Connect. store is schild.db. monitor, requests and botDirectory are nil without a
	// monitoring that counts; of the others each but geo is nil in a build without the
	// module. The blocks are in Blocks.
	store              *store.Store
	storage            storage.Storage
	eventLog           events.EventLog
	auditLog           audit_log.AuditLog
	monitor            monitoring.Monitor
	requests           reqring.Requests
	RuleRepositories   ruleset.RuleRepositories
	exceptions         ruleset.RuleExceptions
	botDirectory       reqring.BotDirectory
	pages              dashboard.Pages
	geo                geo.Geo
	hotPath            hot_path.HotPath
	allowlist          allowlist.Allowlist
	releasedClients    released_clients.ReleasedClients
	wafRules           waf.Rules
	inspections        waf.Inspections
	behaviourRules     behaviour.Rules
	monitoringSettings monitoring.Settings
	// endpoints are of the modules that add operations to this API.
	endpoints []agentapi.ProvidesAgentEndpoints

	// state
	*AgentAPIState
	listener listener
	loops    background_loops.BackgroundLoops
	stopOnce sync.Once
	stopping chan struct{} // closed by EndCalls or Stop
	// streamCheck overrides streamRecheck (tests).
	streamCheck time.Duration
}

// NewAgentAPIService counts on in state, which a reload hands from one config to the
// next.
func NewAgentAPIService(apiConfig agent_config.AgentAPIConfig, c modules.SchildCore, state *AgentAPIState) *AgentAPIService {
	s := &AgentAPIService{apiConfig: apiConfig, core: c, runningWebsites: c.Websites, config: c.Config, log: c.Log,
		exceptions:    ruleset.NoRuleExceptions,
		AgentAPIState: state, loops: background_loops.BackgroundLoops{Log: c.Log}, stopping: make(chan struct{})}
	s.Blocks, s.probe = s.blockDependencies(), s.probeDependencies()
	s.Firewall = &firewallHandoff{Blocks: s.firewallBlocks, firewallReports: &state.firewall}
	return s
}

func (s *AgentAPIService) Connect(builtModules modules.BuiltModules) error {
	found, err := builtModules.FindRequired[storage.Storage]()
	if err != nil {
		return err
	}
	s.store, s.storage = found.Database(), found
	errs := make([]error, 15)
	var counting monitoring.Monitoring
	counting, errs[0] = builtModules.FindOrAbsent(monitoring.NoMonitoring)
	s.monitoringSettings = counting.Settings()
	s.monitor, s.requests = counting.Numbers(), counting.Requests()
	var catalogue bots.Bots
	if catalogue, errs[1] = builtModules.FindOrAbsent[bots.Bots](nil); catalogue != nil && s.monitoringSettings.Enabled {
		s.botDirectory = catalogue
	}
	s.pages, errs[2] = builtModules.FindOrAbsent[dashboard.Pages](nil)
	s.RuleRepositories, errs[3] = builtModules.FindOrAbsent[ruleset.RuleRepositories](nil)
	s.geo, errs[4] = builtModules.FindOrAbsent(geo.NoGeo)
	s.wafRules, errs[5] = builtModules.FindOrAbsent[waf.Rules](nil)
	s.behaviourRules, errs[6] = builtModules.FindOrAbsent[behaviour.Rules](nil)
	s.Blocks.blocks, errs[7] = builtModules.FindOrAbsent[behaviour.Blocks](nil)
	s.inspections, errs[8] = builtModules.FindOrAbsent(waf.NoInspections)
	s.eventLog, errs[9] = builtModules.FindOrAbsent(events.NoEventLog)
	s.auditLog, errs[10] = builtModules.FindOrAbsent(audit_log.NoAuditLog(s.store))
	s.hotPath, errs[11] = builtModules.FindRequired[hot_path.HotPath]()
	s.allowlist, errs[12] = builtModules.FindOrAbsent[allowlist.Allowlist](allowlist.NoAllowlist)
	s.exceptions, errs[13] = builtModules.FindOrAbsent(ruleset.NoRuleExceptions)
	s.releasedClients, errs[14] = builtModules.FindOrAbsent[released_clients.ReleasedClients](released_clients.NoReleasedClients)
	s.endpoints = builtModules.FindAll[agentapi.ProvidesAgentEndpoints]()
	return errors.Join(errs...)
}

// Load reads the switch as it is stored. At a reload the state has it already.
func (s *AgentAPIService) Load(ctx context.Context) error {
	if !s.loaded {
		s.agentSwitch.load(ctx, s.store, s.log)
		s.loaded = true
	}
	return nil
}

func (*AgentAPIService) StartSlot() modules.StartSlot { return modules.StartSlotFeatures }

func (*AgentAPIService) StopSlot() modules.StopSlot { return modules.StopSlotFeatures }

// Start writes the call log and, with the switch on, opens the listener. A port
// in use is logged and never stops the gateway.
func (s *AgentAPIService) Start() {
	if s.core.NoListeners {
		return
	}
	s.loops.Start(context.Background(), "agent-api-log", s.writeCallLog)
	s.agentSwitch.mu.Lock()
	defer s.agentSwitch.mu.Unlock()
	s.agentSwitch.serving = s
	if !s.agentSwitch.on(s) {
		s.log.Info("agent API off", "source", s.agentSwitch.source(s))
		return
	}
	if err := s.listener.open(s); err != nil {
		s.log.Error("agent API listener not started (request handling is not affected)", "addr", s.apiConfig.Listen, "err", err)
	}
}

// EndCalls waits for the calls that run (modules.EndsCalls), without the lock:
// a call may ask for the switch.
func (s *AgentAPIService) EndCalls(ctx context.Context) {
	s.endWaiting()
	s.agentSwitch.mu.Lock()
	server := s.listener.server
	s.agentSwitch.mu.Unlock()
	if server != nil {
		_ = server.Shutdown(ctx)
	}
}

// Stop ends the listener. Calls on their way get their answer; those that wait
// for something new, streams and `schild firewall run`, end at once and call
// again.
func (s *AgentAPIService) Stop() {
	s.endWaiting()
	s.agentSwitch.mu.Lock()
	if s.agentSwitch.serving == s {
		s.agentSwitch.serving = nil
	}
	if l := &s.listener; l.server != nil {
		own_listener.StopServer(l.ln, l.server)
		l.ln, l.server = nil, nil
	}
	s.agentSwitch.mu.Unlock()
	s.loops.Stop()
}

func (s *AgentAPIService) endWaiting() { s.stopOnce.Do(func() { close(s.stopping) }) }

// Handler answers the calls to a listener on addr. A call for another host is refused.
func (s *AgentAPIService) Handler(addr string) http.Handler {
	s.prepareRoutes()
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { s.serveCall(w, r, addr) })
}

// prepareRoutes waits for the first Handler: a gateway that never serves this API gets
// no key for its pseudonyms in schild.db.
func (s *AgentAPIService) prepareRoutes() {
	s.prepareOnce.Do(func() {
		key, err := s.store.PseudonymKey(context.Background())
		if err != nil {
			// Without the stored key pseudonyms still work, only not across restarts.
			key = make([]byte, 32)
			_, _ = rand.Read(key)
		}
		s.pseudonymKey = key
		s.mux, s.writes = http.NewServeMux(), newWriteTable()
		s.addOwnRoutes()
		s.addModuleRoutes()
		s.mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
			writeProblem(w, http.StatusForbidden, "forbidden", "Not part of the agent API.")
		})
	})
}

func (s *AgentAPIService) now() time.Time { return time.Now().UTC() }

func (s *AgentAPIService) cfg() *config.Site { return s.config() }

var (
	_ modules.SchildService        = (*AgentAPIService)(nil)
	_ agentapi.AgentAPI            = (*AgentAPIService)(nil)
	_ cluster.ProvidesFollowedKeys = (*AgentAPIService)(nil)
	_ modules.EndsCalls            = (*AgentAPIService)(nil)
	_ modules.ConnectsToOthers     = (*AgentAPIService)(nil)
	_ modules.LoadsStoredState     = (*AgentAPIService)(nil)
)

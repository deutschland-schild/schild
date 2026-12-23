package impl

import (
	"context"
	"crypto/rand"
	"log/slog"
	"net/http"
	"sync"
	"time"

	"github.com/deutschland-schild/schild/contract/config"
	"github.com/deutschland-schild/schild/gateway/internal/core/auditlog"
	"github.com/deutschland-schild/schild/gateway/internal/core/eventlog"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/core/sites"
	"github.com/deutschland-schild/schild/gateway/internal/core/store"
	"github.com/deutschland-schild/schild/gateway/internal/feature/agentapi"
	agent_config "github.com/deutschland-schild/schild/gateway/internal/feature/agentapi/config"
	"github.com/deutschland-schild/schild/gateway/internal/feature/bots"
	"github.com/deutschland-schild/schild/gateway/internal/feature/cluster"
	"github.com/deutschland-schild/schild/gateway/internal/feature/dashboard"
	"github.com/deutschland-schild/schild/gateway/internal/feature/monitoring"
	"github.com/deutschland-schild/schild/gateway/internal/feature/monitoring/reqring"
	"github.com/deutschland-schild/schild/gateway/internal/feature/waf/ruleset"
)

const prefix = "/agent/v0"

// AgentAPIService is the agent API of one config:
//
//   - NewAgentAPIService opens nothing
//   - Start opens the listener while the switch is on. The routes are made then, or
//     with the first Handler, because the other modules are there only now
//   - EndCalls and Stop end what waits for something new, and let the others answer
//
// A reload makes a new one. What it must not lose lies in AgentAPIState.
type AgentAPIService struct {
	// dependencies
	apiConfig agent_config.AgentAPIConfig // the settings of this API, config those of schild.yaml
	core      modules.SchildCore
	store     *store.Store
	eventLog  *eventlog.Log
	sites     *sites.Registry
	auditLog  *auditlog.Log
	config    func() *config.Site
	log       *slog.Logger
	// exceptions are the rule exceptions (ADR-0006).
	exceptions modules.AgentExceptions

	// instantiated
	Blocks   *blockDependencies
	Firewall *firewallHandoff
	probe    *probeDependencies

	// instantiated by prepareRoutes, when every module of the config is there
	prepareOnce  sync.Once
	mux          *http.ServeMux
	writes       *writeTable
	pseudonymKey []byte
	// Of other modules. Each is nil in a build without the module, monitor and
	// requests with monitoring off as well.
	monitor          monitoring.Monitor
	requests         reqring.Requests
	RuleRepositories ruleset.RuleRepositories
	botDirectory     reqring.BotDirectory
	pages            dashboard.Pages

	// state
	*AgentAPIState
	listener    listener
	stopCallLog func() // nil before Start
	stopOnce    sync.Once
	stopping    chan struct{} // closed by EndCalls or Stop
	// streamCheck overrides streamRecheck (tests).
	streamCheck time.Duration
}

// NewAgentAPIService counts on in state, which a reload hands from one config to the
// next.
func NewAgentAPIService(apiConfig agent_config.AgentAPIConfig, c modules.SchildCore, state *AgentAPIState) *AgentAPIService {
	s := &AgentAPIService{apiConfig: apiConfig, core: c, store: c.Store, eventLog: c.Events, sites: c.Sites, auditLog: c.Audit, config: c.Config, log: c.Log,
		exceptions:    c.ForAgentAPI.Exceptions,
		AgentAPIState: state, stopping: make(chan struct{})}
	s.Blocks, s.probe = s.blockDependencies(), s.probeDependencies()
	s.Firewall = &firewallHandoff{Blocks: s.firewallBlocks, firewallReports: &state.firewall}
	return s
}

// Start writes the call log and, with the switch on, opens the listener. A port
// in use is logged and never stops the gateway.
func (s *AgentAPIService) Start() {
	if s.core.Listen == nil {
		return
	}
	s.stopCallLog = s.core.Loop("agent-api-log", s.writeCallLog)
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

// EndCalls waits for the calls that run (modules.AnswersCalls), without the lock:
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
		modules.StopServer(l.ln, l.server)
		l.ln, l.server = nil, nil
	}
	s.agentSwitch.mu.Unlock()
	if s.stopCallLog != nil {
		s.stopCallLog()
		s.stopCallLog = nil
	}
}

func (s *AgentAPIService) endWaiting() { s.stopOnce.Do(func() { close(s.stopping) }) }

// Handler answers the calls to a listener on addr. A call for another host is refused.
func (s *AgentAPIService) Handler(addr string) http.Handler {
	s.prepareRoutes()
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { s.serveCall(w, r, addr) })
}

// prepareRoutes needs all modules of the config, so it waits for the first Handler.
func (s *AgentAPIService) prepareRoutes() {
	s.prepareOnce.Do(func() {
		key, err := s.store.PseudonymKey(context.Background())
		if err != nil {
			// Without the stored key pseudonyms still work, only not across restarts.
			key = make([]byte, 32)
			_, _ = rand.Read(key)
		}
		s.pseudonymKey = key
		s.findModules()
		s.mux, s.writes = http.NewServeMux(), newWriteTable()
		s.addOwnRoutes()
		s.addModuleRoutes()
		s.mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
			writeProblem(w, http.StatusForbidden, "forbidden", "Not part of the agent API.")
		})
	})
}

func (s *AgentAPIService) findModules() {
	// Two of a kind are refused with their config.
	if m, ok, _ := modules.Find[monitoring.Monitoring](s.core.Services()); ok {
		// A nil *T in an interface is not nil, so each is looked at.
		if n := m.Numbers(); n != nil {
			s.monitor = n
		}
		if r := m.Requests(); r != nil {
			s.requests = r
		}
	}
	s.pages, _, _ = modules.Find[dashboard.Pages](s.core.Services())
	s.RuleRepositories, _, _ = modules.Find[ruleset.RuleRepositories](s.core.Services())
	if m, ok, _ := modules.Find[bots.Bots](s.core.Services()); ok && monitoring.SettingsOf(s.core).Enabled {
		s.botDirectory = m
	}
}

func (s *AgentAPIService) now() time.Time { return time.Now().UTC() }

func (s *AgentAPIService) cfg() *config.Site { return s.config() }

var (
	_ modules.SchildService    = (*AgentAPIService)(nil)
	_ agentapi.HasSwitch       = (*AgentAPIService)(nil)
	_ cluster.FollowsSharedKey = (*AgentAPIService)(nil)
	_ modules.AnswersCalls     = (*AgentAPIService)(nil)
)

package impl

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"sync"
	"time"

	contract "github.com/deutschland-schild/schild/contract/integration"
	"github.com/deutschland-schild/schild/gateway/internal/core/auditlog"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/core/sites"
	"github.com/deutschland-schild/schild/gateway/internal/feature/agentapi"
	"github.com/deutschland-schild/schild/gateway/internal/feature/behaviour"
	"github.com/deutschland-schild/schild/gateway/internal/feature/dashboard"
	"github.com/deutschland-schild/schild/gateway/internal/feature/integrationapi"
	"github.com/deutschland-schild/schild/gateway/internal/feature/integrationapi/config"
	"github.com/deutschland-schild/schild/gateway/internal/feature/integrationapi/for_agent_api"
	"github.com/deutschland-schild/schild/gateway/internal/feature/integrationapi/portal_api_keys"
	"github.com/deutschland-schild/schild/gateway/internal/feature/monitoring"
	"github.com/deutschland-schild/schild/gateway/internal/feature/storage"
	"github.com/deutschland-schild/schild/gateway/internal/feature/storage/store"
	"github.com/deutschland-schild/schild/gateway/internal/lib/own_listener"
	"github.com/deutschland-schild/schild/gateway/internal/lib/tlslisten"
)

const prefix = contract.Prefix

// IntegrationAPIService is the integration API of one config:
//
//   - NewIntegrationAPIService opens nothing
//   - Start opens the listener when the settings enable the API
//   - EndCalls and Stop let calls on their way get their answer
//
// Its endpoints in the agent API are there with the listener closed too.
type IntegrationAPIService struct {
	// dependencies
	settings config.IntegrationAPIConfig
	core     modules.SchildCore
	sites    *sites.Registry
	auditLog *auditlog.Log // nil in tests of a part
	log      *slog.Logger
	// exceptions are the rule exceptions (nil: their operations answer 404).
	exceptions *modules.ExceptionDeps
	// Now is the clock, nil for the real one.
	Now func() time.Time

	// instantiated by prepareRoutes
	prepareOnce         sync.Once
	mux                 *http.ServeMux
	operations          map[string]operation // pattern -> operation
	gatewayPseudonymKey []byte

	// Of other modules, from Connect. store is schild.db, and portalKeys are the keys in it.
	// blocks and pages are nil in a build without the
	// module.
	store      *store.Store
	portalKeys *portal_api_keys.Store
	blocks     behaviour.WebsiteBlocks
	pages      dashboard.Pages
	// monitoringNumbers are the history of every gateway of the group, nil without a
	// monitoring that counts.
	monitoringNumbers monitoring.NodeView
	// endpoints are of the modules that add operations to this API.
	endpoints []integrationapi.ProvidesIntegrationEndpoints

	// state
	*IntegrationAPIState
	runningCalls chan struct{} // room for max_concurrent_total
	reportCache  reportCache
	listener     listener
}

// listener is the listener of this API (ADR-0009).
type listener struct {
	mu   sync.Mutex
	srv  *http.Server
	stop func()
}

// NewIntegrationAPIService reads through the same stores as the dashboard, with the
// website of the session in every query, and writes rule exceptions and blocks as the
// portal key.
func NewIntegrationAPIService(settings config.IntegrationAPIConfig, core modules.SchildCore, state *IntegrationAPIState) *IntegrationAPIService {
	return &IntegrationAPIService{settings: settings, core: core, sites: core.Sites, auditLog: core.Audit, log: core.Log,
		exceptions: core.Exceptions, IntegrationAPIState: state}
}

func (s *IntegrationAPIService) Connect(others modules.Others) error {
	found, err := modules.FindRequired[storage.Storage](others)
	if err != nil {
		return err
	}
	s.store = found.Database()
	s.portalKeys = portal_api_keys.NewStore(s.store)
	errs := make([]error, 3)
	var counting monitoring.Monitoring
	counting, errs[0] = modules.FindOrAbsent(others, monitoring.NoMonitoring)
	if n := counting.Numbers(); n != nil {
		s.monitoringNumbers = n.Group()
	}
	s.blocks, errs[1] = modules.FindOrAbsent[behaviour.WebsiteBlocks](others, nil)
	s.pages, errs[2] = modules.FindOrAbsent[dashboard.Pages](others, nil)
	s.endpoints = modules.All[integrationapi.ProvidesIntegrationEndpoints](others)
	return errors.Join(errs...)
}

func (*IntegrationAPIService) StartSlot() modules.StartSlot { return modules.StartSlotFeatures }

func (*IntegrationAPIService) StopSlot() modules.StopSlot { return modules.StopSlotFeatures }

// Start opens the listener when the settings enable the API. It has its own
// address and never shares one with the websites, the dashboard or the agent
// API (the core refuses such a config). Off loopback it serves TLS 1.3 with
// the certificate of the tls setting. A listener that does not start is
// logged and never stops the gateway.
func (s *IntegrationAPIService) Start() {
	c := s.settings
	if !c.Enabled || s.core.NoListeners {
		return
	}
	s.listener.mu.Lock()
	defer s.listener.mu.Unlock()
	addr := c.Listen
	fail := func(err error) {
		s.log.Error("integration API listener not started (request handling is not affected)", "addr", addr, "err", err)
	}
	ln, err := own_listener.Listen(addr)
	if err != nil {
		fail(err)
		return
	}
	scheme := "http"
	if !c.Loopback() {
		wrapped, err := tlslisten.Wrap(ln, c.TLS.CertFile, c.TLS.KeyFile)
		if err != nil {
			_ = ln.Close()
			fail(err)
			return
		}
		ln = wrapped
		scheme = "https"
	}
	srv := &http.Server{Addr: addr, Handler: s.Handler(addr), ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second,
		WriteTimeout: 60 * time.Second, IdleTimeout: 2 * time.Minute, MaxHeaderBytes: 16 << 10}
	stopped := make(chan struct{})
	s.listener.srv = srv
	s.listener.stop = func() {
		close(stopped)
		own_listener.StopServer(ln, srv)
	}
	go func() {
		err := srv.Serve(ln)
		select {
		case <-stopped:
			return
		default:
		}
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			s.log.Error("integration API listener stopped (request handling is not affected)", "addr", addr, "err", err)
		}
	}()
	s.log.Info("integration API listening (portal keys from `schild portal add`)", "addr", addr, "openapi", scheme+"://"+addr+"/integration/v0/openapi.json")
}

// EndCalls waits for the calls that run (modules.AnswersCalls).
func (s *IntegrationAPIService) EndCalls(ctx context.Context) {
	s.listener.mu.Lock()
	srv := s.listener.srv
	s.listener.mu.Unlock()
	if srv != nil {
		_ = srv.Shutdown(ctx)
	}
}

func (s *IntegrationAPIService) Stop() {
	s.listener.mu.Lock()
	defer s.listener.mu.Unlock()
	if s.listener.stop != nil {
		s.listener.stop()
		s.listener.stop = nil
	}
}

func (s *IntegrationAPIService) Handler(addr string) http.Handler {
	s.prepareRoutes()
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { s.serveCall(w, r, addr) })
}

// prepareRoutes builds the route table on first use, so that a gateway that never serves
// this API gets no key for its pseudonyms in schild.db: the session, read, control and
// change routes of the OpenAPI document, each with what it needs to know
// about its caller.
func (s *IntegrationAPIService) prepareRoutes() {
	s.prepareOnce.Do(func() {
		key, err := s.store.PseudonymKey(context.Background())
		if err != nil {
			key = contract.NewSignKey()
		}
		s.gatewayPseudonymKey = key
		s.runningCalls = make(chan struct{}, max(1, s.settings.MaxConcurrentTotal))
		s.operations = map[string]operation{}
		mux := http.NewServeMux()
		s.mountRoutes(mux)
		s.mux = mux
	})
}

func (s *IntegrationAPIService) AgentEndpoints() []agentapi.Endpoint {
	return for_agent_api.Endpoints(s)
}

func (s *IntegrationAPIService) now() time.Time {
	if s.Now != nil {
		return s.Now().UTC()
	}
	return time.Now().UTC()
}

var (
	_ modules.SchildService           = (*IntegrationAPIService)(nil)
	_ modules.AnswersCalls            = (*IntegrationAPIService)(nil)
	_ modules.ConnectsToOthers        = (*IntegrationAPIService)(nil)
	_ integrationapi.PortalKeys       = (*IntegrationAPIService)(nil)
	_ agentapi.ProvidesAgentEndpoints = (*IntegrationAPIService)(nil)
)

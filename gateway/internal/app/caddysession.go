package app

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"sync"
	"time"

	"github.com/deutschland-schild/schild/contract/config"
	"github.com/deutschland-schild/schild/gateway/internal/gate"
	"github.com/deutschland-schild/schild/gateway/internal/hotpath/caddymod"
)

// Session is one Caddy-hosted schild: an App that runs inside an external
// Caddy v2 (built with xcaddy and gateway/caddyplugin) instead of the
// embedded Caddy of `schild run`.
//
// It is the same wiring as App.Run, minus the Caddy HTTP listeners: the
// external Caddy owns the site listeners and calls http.handlers.schild,
// which serves this Session's gate. Start opens the listeners schild owns
// (metrics, health, dashboard, agent API, integration API) and starts the
// background loops. Cleanup ends all of it in the order App.Run does: loops
// cancelled, listeners shut down, events and summaries flushed, the stores
// closed.
//
// A Session does not bind its gate with caddymod.Bind: the Caddy plugin
// hands the gate to each http.handlers.schild handler of the config it
// belongs to (caddymod.ExternalProvider / caddymod.ExternalGate), so an
// instance is per schild.yaml and a reload can share it, replace it, or
// release it without a process-wide binding. The standalone `schild` binary
// keeps caddymod.Bind as before and never creates a Session.
//
// A Session implements caddy.Destructor for the caddy.UsagePool of the
// Caddy plugin: Destruct is Cleanup.
type Session struct {
	// App is the running app; its Gate is what the Caddy handler serves.
	App *App
	// Log is the app's logger (the one app.New was given).
	Log *slog.Logger

	// ctx is the life of the Session (the one app.New and Loops got):
	// Cleanup cancels it.
	ctx    context.Context
	cancel context.CancelFunc
	// mu guards started, servers and closed: Start, Cleanup, Running and
	// serve may run on different goroutines (a reload can replace a session
	// while handlers of the old config still hold it).
	mu      sync.Mutex
	started bool
	closed  bool
	servers []*http.Server
	once    sync.Once
	done    chan struct{}
	// tmpClaim is this Session's claim on the process-wide TMPDIR (BodyTemp
	// sessions only; tmpdirstack.go). Cleanup releases it.
	tmpClaim *tmpdirClaim
}

// SessionOptions tune a Session.
type SessionOptions struct {
	// ConfigPath is the schild.yaml path ("" uses $SCHILD_CONFIG or the
	// default /etc/schild/schild.yaml, as app.LoadConfig does).
	ConfigPath string
	// ConfigBytes is schild.yaml content already read from disk. When set it
	// is loaded and validated instead of reading ConfigPath again: the Caddy
	// plugin computes its pool key digest from these bytes, and the instance
	// must run exactly that content (no second read, no time-of-check /
	// time-of-use gap). ConfigPath still names the file the app reports.
	ConfigBytes []byte
	// DataDir overrides storage.path ($SCHILD_DATA_DIR), like `schild -data`.
	DataDir string
	// Log is the logger of the app (nil: slog.Default()).
	Log *slog.Logger
	// BodyTemp is set when the Session owns the data directory: it empties
	// the temp space of request bodies and points TMPDIR at it (as
	// `schild run` does). The Caddy plugin sets it: no `schild run` process
	// is around to do it.
	BodyTemp bool
}

// NewSession builds a Session from schild.yaml without starting listeners or
// loops. Start begins serving; Cleanup must be called (also after a Start
// that failed partway, as Caddy does on provisioning errors).
func NewSession(ctx context.Context, o SessionOptions) (*Session, error) {
	inner, cancel := context.WithCancel(ctx)
	opts := Options{ConfigPath: o.ConfigPath, DataDir: o.DataDir, Log: o.Log, NoListeners: true, BodyTemp: o.BodyTemp}
	if o.ConfigBytes != nil {
		opts.configBytes = o.ConfigBytes
	}
	var claim *tmpdirClaim
	if o.BodyTemp {
		// New's openStore calls PrepareBodyTemp, which points TMPDIR at the
		// data directory's body temp space. Claim TMPDIR before that, while
		// it still holds the previous value (tmpdirstack.go).
		claim = pushTmpdirClaim(BodyTempDir(DataDirFor(o.ConfigPath, o.ConfigBytes, o.DataDir)))
	}
	a, err := New(inner, opts)
	if err != nil {
		cancel()
		releaseTmpdirClaim(claim)
		return nil, err
	}
	log := o.Log
	if log == nil {
		log = slog.Default()
	}
	s := &Session{App: a, Log: log, ctx: inner, cancel: cancel, done: make(chan struct{}), tmpClaim: claim}
	return s, nil
}

// ValidateCaddySite is the non-colliding validation the Caddy plugin runs on
// a new schild.yaml before it stops the instance that serves the data
// directory: a bad config fails the reload with the previous instance
// untouched. It checks what Start would refuse before binding anything:
// enabled management listeners that would not open (dashboard names every
// interface without dashboard.tls, invalid addresses), a dashboard TLS
// certificate that does not load, and the same rules config.ParseSite leaves
// to the runtime. The body itself was already parsed and validated by
// config.ParseSite in loadInstance.
func ValidateCaddySite(cfg *config.Site) error {
	if cfg == nil {
		return errors.New("schild: empty config")
	}
	for name, addr := range map[string]string{
		"metrics": cfg.Listen.Metrics,
		"health":  cfg.Listen.Health,
	} {
		if addr == "" {
			continue
		}
		if _, _, err := net.SplitHostPort(addr); err != nil {
			return fmt.Errorf("%s listener %q: %w", name, addr, err)
		}
	}
	if cfg.Listen.Metrics != "" {
		if err := checkMetricsListener(cfg.Listen.Metrics, nil); err != nil {
			return err
		}
	}
	if *cfg.Dashboard.Enabled {
		if err := validateDashboardListener(cfg); err != nil {
			return err
		}
	}
	if cfg.AgentAPI.On() {
		if _, _, err := net.SplitHostPort(cfg.AgentAPI.Listen); err != nil {
			return fmt.Errorf("agent API listener %q: %w", cfg.AgentAPI.Listen, err)
		}
		if anyInterface(cfg.AgentAPI.Listen) && !inContainer() && os.Getenv(anyInterfaceEnv) != "1" {
			return errAnyInterface
		}
	}
	if cfg.IntegrationAPI.Enabled {
		if _, _, err := net.SplitHostPort(cfg.IntegrationAPI.Listen); err != nil {
			return fmt.Errorf("integration API listener %q: %w", cfg.IntegrationAPI.Listen, err)
		}
		if !cfg.IntegrationAPI.Loopback() {
			if _, err := tls.LoadX509KeyPair(cfg.IntegrationAPI.TLS.CertFile, cfg.IntegrationAPI.TLS.KeyFile); err != nil {
				return fmt.Errorf("integration API listener %s: %w", cfg.IntegrationAPI.Listen, err)
			}
		}
	}
	return nil
}

// validateDashboardListener checks, without binding, what openDashboard
// would refuse when it opens the dashboard listener.
func validateDashboardListener(cfg *config.Site) error {
	addr := cfg.Listen.Dashboard
	if _, _, err := net.SplitHostPort(addr); err != nil {
		return fmt.Errorf("dashboard listener %q: %w", addr, err)
	}
	if !cfg.Dashboard.TLS.On() {
		if unspecifiedAddr(addr) && os.Getenv(dashboardAnyInterfaceEnv) != "1" {
			return fmt.Errorf("dashboard listener %s: listen.dashboard names every interface without dashboard.tls; use 127.0.0.1, set dashboard.tls, or set %s=1 only when the port is not reachable from outside (e.g. published on 127.0.0.1 of the host)", addr, dashboardAnyInterfaceEnv)
		}
		return nil
	}
	if _, err := tls.LoadX509KeyPair(cfg.Dashboard.TLS.CertFile, cfg.Dashboard.TLS.KeyFile); err != nil {
		return fmt.Errorf("dashboard listener %s: %w", addr, err)
	}
	return nil
}

// Gate returns the gate the Caddy handler serves.
func (s *Session) Gate() (*gate.Gate, error) {
	if s == nil || s.App == nil || s.App.Gate == nil {
		return nil, errors.New("schild: session has no gate")
	}
	return s.App.Gate, nil
}

// Validate checks that the Session can serve: the gate exists and is ready
// (its first WAF instance is in place). It implements caddy.Validator of the
// config that holds the Session.
func (s *Session) Validate() error {
	if s == nil || s.App == nil || s.App.Gate == nil {
		return errors.New("schild: session has no gate")
	}
	if !s.App.Gate.Ready() {
		return errors.New("schild: the gate is not ready (no WAF instance loaded); see the schild log")
	}
	return nil
}

// Start opens the listeners schild owns and starts the background loops.
// The HTTP site listener belongs to the external Caddy.
//
// A listener address that cannot be bound (in use by another process, or
// by another schild instance of this process) fails the start: the config
// load reports it and the session is cleaned up.
func (s *Session) Start() error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return errors.New("schild: session already cleaned up")
	}
	if s.started {
		s.mu.Unlock()
		return errors.New("schild: session already started")
	}
	// Mark the session started before anything runs outside the lock: a
	// second Start (a concurrent reload) fails here, and a Cleanup racing
	// with this one sees started=true and shuts down everything this Start
	// opened (addServer closes a server that arrives after Cleanup).
	s.started = true
	s.mu.Unlock()
	cfg := s.App.Config()
	s.App.Loops(s.ctx)
	if err := s.openListeners(cfg); err != nil {
		_ = s.Cleanup()
		return err
	}
	if s.App.setupCode != "" && *cfg.Dashboard.Enabled {
		s.Log.Warn("FIRST START: the dashboard has no password yet. Open dashboard_url (from your own machine through ssh -L, see docs) and set one with setup_code. Show the code again: schild dashboard setup-code",
			"setup_code", s.App.setupCode, "dashboard_url", DashboardURL(cfg.Listen.Dashboard, cfg.Dashboard.TLS.On()), "dashboard", cfg.Listen.Dashboard)
	}
	WarnDashboardExposed(s.Log, cfg)
	WarnMetricsExposed(s.Log, cfg)
	s.Log.Info("schild running in Caddy", "caddy", caddymod.CaddyVersion(), "dashboard", cfg.Listen.Dashboard, "metrics", cfg.Listen.Metrics)
	return nil
}

// openListeners opens the listeners the app serves itself (metrics, health,
// dashboard, agent API, integration API), as App.Run does with listeners
// enabled. The HTTP site listener belongs to the external Caddy.
//
// Each listener is bound here before it serves, so an address that cannot be
// bound fails the config load as an App.Run start does.
func (s *Session) openListeners(cfg *config.Site) error {
	a := s.App
	metricsMux := http.NewServeMux()
	metricsMux.Handle("GET /metrics", a.Metrics.Handler())
	metricsMux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("ok\n")) })
	metricsMux.HandleFunc("GET /readyz", a.readiness)
	if err := checkMetricsListener(cfg.Listen.Metrics, s.Log); err != nil {
		return err
	}
	ms := &http.Server{Addr: cfg.Listen.Metrics, Handler: metricsMux, ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 2 * time.Minute}
	if err := s.serve(ms, "metrics", false); err != nil {
		return err
	}
	if cfg.Listen.Health != "" {
		hs := &http.Server{Addr: cfg.Listen.Health, Handler: a.HealthHandler(), ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 2 * time.Minute}
		if err := s.serve(hs, "health", true); err != nil {
			return err
		}
	}
	if *cfg.Dashboard.Enabled {
		if err := s.openDashboard(cfg); err != nil {
			return err
		}
	}
	a.startAgentListener(s.addServer)
	a.startAgentAPI(s.ctx)
	a.startIntegrationAPI()
	return nil
}

// addServer records a running server for Cleanup (under s.mu; a cleanup that
// already ran closes it at once instead of leaking it).
func (s *Session) addServer(srv *http.Server) {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		_ = srv.Close()
		return
	}
	s.servers = append(s.servers, srv)
	s.mu.Unlock()
}

// serve binds srv.Addr and serves srv in the background. health wraps the
// listener for the PROXY protocol (HealthListener, as App.Run's
// listenHealth).
func (s *Session) serve(srv *http.Server, name string, health bool) error {
	ln, err := net.Listen("tcp", srv.Addr)
	if err != nil {
		return fmt.Errorf("%s listener %s: %w", name, srv.Addr, err)
	}
	if health {
		ln = HealthListener(ln)
	}
	s.addServer(srv)
	go func() {
		if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			s.Log.Error("listener stopped (request handling is in the Caddy handler, not affected)", "listener", name, "addr", srv.Addr, "err", err)
		}
	}()
	return nil
}

// openDashboard opens the dashboard listener (TLS when dashboard.tls is on,
// else plain HTTP as App.Run's listenDashboard).
func (s *Session) openDashboard(cfg *config.Site) error {
	a := s.App
	srv := &http.Server{Addr: cfg.Listen.Dashboard, Handler: a.Dashboard.Handler(), ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 2 * time.Minute}
	if !cfg.Dashboard.TLS.On() {
		if unspecifiedAddr(srv.Addr) && os.Getenv(dashboardAnyInterfaceEnv) != "1" {
			return fmt.Errorf("dashboard listener %s: listen.dashboard names every interface without dashboard.tls; use 127.0.0.1, set dashboard.tls, or set %s=1 only when the port is not reachable from outside (e.g. published on 127.0.0.1 of the host)", srv.Addr, dashboardAnyInterfaceEnv)
		}
		return s.serve(srv, "dashboard", false)
	}
	ln, err := net.Listen("tcp", srv.Addr)
	if err != nil {
		return fmt.Errorf("dashboard listener %s: %w", srv.Addr, err)
	}
	ln, err = wrapTLSListener(ln, cfg.Dashboard.TLS.CertFile, cfg.Dashboard.TLS.KeyFile)
	if err != nil {
		return fmt.Errorf("dashboard listener %s: %w", srv.Addr, err)
	}
	s.addServer(srv)
	go func() {
		if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			s.Log.Error("listener stopped (request handling is in the Caddy handler, not affected)", "listener", "dashboard", "addr", srv.Addr, "err", err)
		}
	}()
	return nil
}

// Cleanup stops the session: loops cancelled, listeners shut down, events
// and summaries flushed, the store closed. It is idempotent and safe after a
// Start that failed partway.
func (s *Session) Cleanup() error {
	s.once.Do(func() {
		defer close(s.done)
		s.cleanup()
	})
	return nil
}

// Destruct implements caddy.Destructor: the usage pool of the Caddy plugin
// calls it when the last handler that used this session is gone.
func (s *Session) Destruct() error { return s.Cleanup() }

func (s *Session) cleanup() {
	a := s.App
	s.mu.Lock()
	s.closed = true
	servers := s.servers
	s.servers = nil
	s.mu.Unlock()
	defer s.releaseTmpDir()
	sctx, scancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer scancel()
	for _, srv := range servers {
		_ = srv.Shutdown(sctx)
	}
	if a != nil {
		a.stopAgentAPI()
		a.stopIntegrationAPI()
		// Flush before the loops end, as App.Run does: the writers of
		// events and summaries are the loops of goLoop.
		if a.Events != nil {
			a.Events.Flush(sctx)
		}
		a.flushSummaries(sctx)
	}
	if s.cancel != nil {
		s.cancel()
	}
	if a != nil {
		if !a.waitLoops(5*time.Second) && s.Log != nil {
			s.Log.Warn("background loops still running at shutdown; closing the stores anyway")
		}
		a.cleanupComponents()
		if a.Cluster != nil {
			a.Cluster.Close()
		}
		a.closeAudit()
		if a.Store != nil {
			_ = a.Store.Close()
		}
	}
}

// Done is closed when Cleanup finished.
func (s *Session) Done() <-chan struct{} { return s.done }

// Running reports whether the session was started and not yet cleaned up.
func (s *Session) Running() bool {
	if s == nil {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.started && !s.closed
}

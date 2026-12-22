package app

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"sync"
	"time"

	"github.com/deutschland-schild/schild/contract/config"
)

// runState is what Start opened and Stop closes.
type runState struct {
	// mu guards started, stopped and servers: a config load can stop an app
	// on another goroutine than the one that starts it.
	mu      sync.Mutex
	started bool
	stopped bool
	servers []*http.Server
	// cancel ends the background loops, cancelNew what New started.
	cancel, cancelNew context.CancelFunc
	once              sync.Once
	done              chan struct{}
	// tmpClaim is this app's claim on the process-wide TMPDIR (BodyTemp
	// only; tmpdirstack.go).
	tmpClaim *tmpdirClaim
}

// Start starts the background loops and opens the management listeners
// (metrics, health, dashboard, agent API, integration API). The site
// listeners belong to Caddy.
//
// A listener address that cannot be bound fails the start. The caller calls
// Stop then as well: it ends whatever was started and closes the store.
func (a *App) Start() error {
	ctx, cancel := context.WithCancel(context.Background())
	a.run.mu.Lock()
	switch {
	case a.run.stopped:
		a.run.mu.Unlock()
		cancel()
		return errors.New("schild: stopped already")
	case a.run.started:
		a.run.mu.Unlock()
		cancel()
		return errors.New("schild: started already")
	}
	// Marked before anything runs outside the lock: a Stop racing with this
	// Start sees it and closes everything this Start opens (addServer).
	a.run.started, a.run.cancel = true, cancel
	a.run.mu.Unlock()
	cfg := a.Config()
	a.Loops(ctx)
	if a.setupCode != "" && *cfg.Dashboard.Enabled {
		// One line, so `grep setup_code` on the log finds everything needed.
		a.log.Warn("FIRST START: the dashboard has no password yet. Open dashboard_url (from your own machine through ssh -L, see docs) and set one with setup_code. Show the code again: schild dashboard setup-code",
			"setup_code", a.setupCode, "dashboard_url", DashboardURL(cfg.Listen.Dashboard, cfg.Dashboard.TLS.On()), "dashboard", cfg.Listen.Dashboard)
	}
	if a.resetPending {
		a.log.Warn("dashboard: access was reset on the host. Set a new password with the one-time setup code shown by schild dashboard reset-password",
			"dashboard", cfg.Listen.Dashboard)
	}
	WarnDashboardExposed(a.log, cfg)
	WarnMetricsExposed(a.log, cfg)
	if a.opts.NoListeners {
		return nil
	}
	return a.openListeners(ctx, cfg)
}

// openListeners binds each management listener before it serves, so an
// address that cannot be bound is an error of Start.
func (a *App) openListeners(ctx context.Context, cfg *config.Site) error {
	mux := http.NewServeMux()
	mux.Handle("GET /metrics", a.Metrics.Handler())
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("ok\n")) })
	mux.HandleFunc("GET /readyz", a.readiness)
	if err := a.serve("metrics", cfg.Listen.Metrics, mux, func() (net.Listener, error) { return listenMetrics(cfg.Listen.Metrics, a.log) }); err != nil {
		return err
	}
	if cfg.Listen.Health != "" {
		if err := a.serve("health", cfg.Listen.Health, a.HealthHandler(), func() (net.Listener, error) { return listenHealth(cfg.Listen.Health) }); err != nil {
			return err
		}
	}
	if *cfg.Dashboard.Enabled {
		if err := a.serve("dashboard", cfg.Listen.Dashboard, a.Dashboard.Handler(), func() (net.Listener, error) {
			return listenDashboard(cfg.Listen.Dashboard, cfg.Dashboard.TLS, a.log)
		}); err != nil {
			return err
		}
	}
	a.startAgentListener(a.addServer)
	a.startAgentAPI(ctx)
	a.startIntegrationAPI()
	return nil
}

// serve opens a listener and serves h on it in the background.
func (a *App) serve(name, addr string, h http.Handler, open func() (net.Listener, error)) error {
	ln, err := open()
	if err != nil {
		return err
	}
	srv := &http.Server{Addr: addr, Handler: h, ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 2 * time.Minute}
	a.addServer(srv)
	go func() {
		if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			a.log.Error("listener stopped (request handling is not affected)", "listener", name, "addr", addr, "err", err)
		}
	}()
	return nil
}

// addServer records a server for Stop. One that arrives after Stop is
// closed at once.
func (a *App) addServer(srv *http.Server) {
	a.run.mu.Lock()
	defer a.run.mu.Unlock()
	if a.run.stopped {
		_ = srv.Close()
		return
	}
	a.run.servers = append(a.run.servers, srv)
}

// Stop shuts the management listeners down, flushes events and summaries,
// ends the loops and closes the store. It is idempotent, works after a Start
// that failed partway or never ran, and returns when all of it is done.
func (a *App) Stop() {
	a.run.once.Do(func() {
		defer close(a.run.done)
		a.stop()
	})
}

func (a *App) stop() {
	a.run.mu.Lock()
	a.run.stopped = true
	servers, cancel := a.run.servers, a.run.cancel
	a.run.servers = nil
	a.run.mu.Unlock()
	defer releaseTmpdirClaim(a.run.tmpClaim)
	ctx, done := context.WithTimeout(context.Background(), 10*time.Second)
	defer done()
	for _, s := range servers {
		_ = s.Shutdown(ctx)
	}
	a.stopAgentAPI()
	a.stopIntegrationAPI()
	// Before the loops end: they write events and summaries.
	a.Events.Flush(ctx)
	a.flushSummaries(ctx)
	if cancel != nil {
		cancel()
	}
	a.run.cancelNew()
	if !a.waitLoops(5 * time.Second) {
		a.log.Warn("background loops still running at shutdown; closing the stores anyway")
	}
	a.cleanupComponents()
	if a.Cluster != nil {
		a.Cluster.Close()
	}
	a.closeAudit()
	_ = a.Store.Close()
}

// Destruct implements caddy.Destructor for the pool of the Caddy plugin.
func (a *App) Destruct() error {
	a.Stop()
	return nil
}

// Stopped is closed when Stop has finished.
func (a *App) Stopped() <-chan struct{} { return a.run.done }

// Running reports whether the app was started and not yet stopped.
func (a *App) Running() bool {
	a.run.mu.Lock()
	defer a.run.mu.Unlock()
	return a.run.started && !a.run.stopped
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
		return checkDashboardAddr(addr)
	}
	if _, err := tls.LoadX509KeyPair(cfg.Dashboard.TLS.CertFile, cfg.Dashboard.TLS.KeyFile); err != nil {
		return fmt.Errorf("dashboard listener %s: %w", addr, err)
	}
	return nil
}

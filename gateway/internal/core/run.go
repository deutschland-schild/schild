package core

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/deutschland-schild/schild/contract/config"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/feature/dashboard"
)

// runState is what Start opened and Stop closes.
type runState struct {
	servers []*http.Server
	// cancel ends the background loops, cancelNew what New started.
	cancel, cancelNew context.CancelFunc
	once              sync.Once
	done              chan struct{}
	// tmpClaim is this gateway's claim on the process-wide TMPDIR (BodyTemp
	// only; tmpdirstack.go).
	tmpClaim *tmpdirClaim
}

// Start starts the background loops and opens the management listeners
// (metrics, health). The site listeners belong to Caddy, those of the modules to
// them.
//
// A listener address that cannot be bound fails the start. The caller calls
// Stop then as well: it ends whatever was started and closes the store. Start
// runs once, and Stop after it: the pool of the Caddy module sees to that.
func (gw *Gateway) Start() error {
	ctx, cancel := context.WithCancel(context.Background())
	gw.run.cancel = cancel
	cfg := gw.Config()
	if gw.opts.BeforeLoops != nil {
		gw.opts.BeforeLoops(gw)
	}
	gw.Loops(ctx)
	listener := gw.dashboardListener()
	if code := gw.setupCode.FirstRunCode(); code != "" && listener.Enabled {
		// One line, so `grep setup_code` on the log finds everything needed.
		gw.log.Warn("FIRST START: the dashboard has no password yet. Open dashboard_url (from your own machine through ssh -L, see docs) and set one with setup_code. Show the code again: schild dashboard setup-code",
			"setup_code", code, "dashboard_url", dashboard.URL(listener.Address, listener.TLS()), "dashboard", listener.Address)
	}
	if gw.setupCode.Pending() {
		gw.log.Warn("dashboard: access was reset on the host. Set a new password with the one-time setup code shown by schild dashboard reset-password",
			"dashboard", listener.Address)
	}
	WarnMetricsExposed(gw.log, cfg)
	if gw.opts.NoListeners {
		return nil
	}
	return gw.openListeners(ctx, cfg)
}

// openListeners binds each management listener before it serves, so an
// address that cannot be bound is an error of Start.
func (gw *Gateway) openListeners(ctx context.Context, cfg *config.Site) error {
	mux := http.NewServeMux()
	mux.Handle("GET /metrics", gw.Metrics.Handler())
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("ok\n")) })
	mux.HandleFunc("GET /readyz", gw.readiness)
	if err := gw.serve("metrics", cfg.Listen.Metrics, mux, func() (net.Listener, error) { return listenMetrics(cfg.Listen.Metrics, gw.log) }); err != nil {
		return err
	}
	if cfg.Listen.Health != "" {
		if err := gw.serve("health", cfg.Listen.Health, gw.HealthHandler(), func() (net.Listener, error) { return listenHealth(cfg.Listen.Health) }); err != nil {
			return err
		}
	}
	return nil
}

// serve opens a listener and serves h on it in the background.
func (gw *Gateway) serve(name, addr string, h http.Handler, open func() (net.Listener, error)) error {
	ln, err := open()
	if err != nil {
		return err
	}
	srv := &http.Server{Addr: addr, Handler: h, ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 2 * time.Minute}
	gw.addServer(srv)
	go func() {
		if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			gw.log.Error("listener stopped (request handling is not affected)", "listener", name, "addr", addr, "err", err)
		}
	}()
	return nil
}

// addServer records a server for Stop.
func (gw *Gateway) addServer(srv *http.Server) { gw.run.servers = append(gw.run.servers, srv) }

// Stop shuts the management listeners down, waits up to 10 s for the calls that
// run, those of the modules included, flushes events and summaries,
// ends the loops and closes the store. It is idempotent, works after a Start
// that failed partway or never ran, and returns when all of it is done.
func (gw *Gateway) Stop() {
	gw.run.once.Do(func() {
		defer close(gw.run.done)
		gw.stop()
	})
}

func (gw *Gateway) stop() {
	defer releaseTmpdirClaim(gw.run.tmpClaim)
	ctx, done := context.WithTimeout(context.Background(), 10*time.Second)
	defer done()
	for _, s := range gw.run.servers {
		_ = s.Shutdown(ctx)
	}
	set := gw.modules.Load()
	set.endCalls(ctx)
	// What is no module yet, the gateway ends where its slot stands.
	for slot := range modules.StopSlots() {
		set.stopSlot(slot)
		switch slot {
		case modules.StopSlotEvents:
			gw.endEvents(ctx)
		case modules.StopSlotMonitoring:
			if g := gw.Group(); g != nil {
				g.Close()
			}
		case modules.StopSlotAuditLog:
			gw.closeAudit()
		case modules.StopSlotStorage:
			_ = gw.Store.Close()
		}
	}
}

// endEvents writes the last events and summaries. Then it ends the background loops, which
// write events too, and with them the jobs, which need the group.
func (gw *Gateway) endEvents(ctx context.Context) {
	gw.Events.Flush(ctx)
	gw.flushSummaries(ctx)
	if g := gw.Group(); g != nil {
		g.Stop()
	}
	if gw.run.cancel != nil {
		gw.run.cancel()
	}
	gw.run.cancelNew()
	if !gw.waitLoops(5 * time.Second) {
		gw.log.Warn("background loops still running at shutdown; closing the stores anyway")
	}
	gw.cleanupComponents()
}

// Stopped is closed when Stop has finished.
func (gw *Gateway) Stopped() <-chan struct{} { return gw.run.done }

// ValidateCaddySite is the non-colliding validation the Caddy plugin runs on
// a new schild.yaml before it stops the instance that serves the data
// directory: a bad config fails the reload with the previous instance
// untouched. It checks what Start would refuse before binding anything:
// enabled management listeners that would not open (dashboard names every
// interface without dashboard.tls, invalid addresses), a dashboard TLS
// certificate that does not load or is of the test lab, a listener on the
// address of the dashboard, and the same rules config.ParseSite leaves
// to the runtime. loaded are the modules of the config, with their settings.
// A listener of the agent API or the integration API that
// does not open is an error in the log and never stops the gateway, so it is
// none here. The body itself was already parsed and validated by
// config.ParseSite in loadInstance.
func ValidateCaddySite(cfg *config.Site, loaded map[string]modules.SchildServiceFactory) error {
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
	for _, l := range dashboardListeners(loaded) {
		if err := dashboard.CheckListener(l); err != nil {
			return err
		}
	}
	return nil
}

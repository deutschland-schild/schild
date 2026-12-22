package app

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/deutschland-schild/schild/contract/config"
	"github.com/deutschland-schild/schild/gateway/internal/auditlog"
	"github.com/deutschland-schild/schild/gateway/internal/buildinfo"
	"github.com/deutschland-schild/schild/gateway/internal/hotpath/caddymod"
	"github.com/pires/go-proxyproto"
)

// startCaddy loads the embedded Caddy: the operator's Caddyfile in ingress
// mode (ADR-0014), else the single proxy route listen.proxy -> upstream.
func (a *App) startCaddy(cfg *config.Site) error {
	if cfg.CaddyIngress() {
		removeStaged(a.dataDir)
		text, sent, err := CaddyfileInForce(cfg, a.dataDir)
		if err != nil {
			return fmt.Errorf("ingress: %w", err)
		}
		if sent {
			a.log.Warn("ingress: the Caddyfile sent with schild ingress load is in force, the file is not read. schild ingress reload -file goes back to the file", "caddyfile", cfg.Ingress.Caddyfile, "sent", SentCaddyfilePath(a.dataDir))
		}
		ing, err := ingressFor(cfg, a.dataDir, text)
		if ing != nil {
			for _, w := range ing.Check.Warnings {
				a.log.Warn("ingress: "+w, "caddyfile", cfg.Ingress.Caddyfile)
			}
		}
		if err != nil {
			return fmt.Errorf("ingress: %w", err)
		}
		// A lost token must not take down sites whose certificates are
		// valid, so this is an error in the log and not a refusal.
		for _, p := range caddymod.DNSTokenProblems(ing.JSON) {
			a.log.Error("ingress: "+p+"; schild serves the certificates it holds and obtains or renews none that needs this token. Fix it and restart schild", "caddyfile", cfg.Ingress.Caddyfile)
		}
		// The gate decides each request by the website of the site block
		// Caddy routed it to (FEAT-04).
		if ing.JSON, err = caddymod.BindWebsites(ing.JSON, a.Sites.View().Set.RouteWebsite); err != nil {
			return fmt.Errorf("ingress: %w", err)
		}
		if err := caddymod.Load(ing.JSON); err != nil {
			return fmt.Errorf("ingress: load Caddyfile %s: %w", cfg.Ingress.Caddyfile, err)
		}
		a.ingress.started(ing, text, func() {
			actx, cancel := context.WithTimeout(context.Background(), auditWait)
			defer cancel()
			if err := a.auditCaddyConfig(actx, ing.JSON, auditlog.Origin{}); err != nil {
				a.log.Error("audit log: the applied configuration is not recorded", "source", configSourceCaddyfile, "err", err)
			}
		})
		var sites []string
		for _, s := range ing.Check.Sites {
			sites = append(sites, s.Name())
		}
		a.log.Info("schild running as ingress", "profile", cfg.Profile, "caddyfile", cfg.Ingress.Caddyfile,
			"storage", ing.StorageRoot, "sites", strings.Join(sites, "; "), "dashboard", cfg.Listen.Dashboard, "metrics", cfg.Listen.Metrics,
			"version", buildinfo.String(), "caddy", caddymod.CaddyVersion())
		return nil
	}
	trusted := cfg.Ingress.TrustedProxies
	if a.proxiesTooBroad {
		trusted = nil // Caddy believes no forwarding header either (FEAT-01)
	}
	var grace time.Duration
	if cfg.Cluster.Enabled {
		grace = cfg.Cluster.Drain.Grace()
	}
	if err := caddymod.Start(caddymod.Options{Listen: cfg.Listen.Proxy, Upstream: cfg.Upstream.URL, UpstreamTimeout: time.Duration(cfg.Upstream.TimeoutMS) * time.Millisecond,
		TrustedProxies: trusted, DataDir: a.dataDir, LogLevel: os.Getenv("SCHILD_CADDY_LOG_LEVEL"), Grace: grace}); err != nil {
		return fmt.Errorf("start proxy: %w", err)
	}
	a.log.Info("schild running", "profile", cfg.Profile, "proxy", cfg.Listen.Proxy, "upstream", cfg.Upstream.URL,
		"dashboard", cfg.Listen.Dashboard, "metrics", cfg.Listen.Metrics, "version", buildinfo.String())
	return nil
}

// PrepareIngress adapts and checks the Caddyfile of schild.yaml (ADR-0014).
func (a *App) PrepareIngress() (*caddymod.Ingress, error) {
	return IngressFor(a.Config(), a.dataDir)
}

// IngressFor adapts and checks the Caddyfile in force for cfg: the one
// `schild ingress load` sent, when the data directory holds one, else the
// file of cfg. The default storage root is <dataDir>/caddy.
func IngressFor(cfg *config.Site, dataDir string) (*caddymod.Ingress, error) {
	sent, err := SentCaddyfile(dataDir)
	if err != nil {
		return nil, err
	}
	return ingressFor(cfg, dataDir, sent)
}

// IngressForCommand is IngressFor for a command that only checks (schild
// ingress validate, schild preflight). The user of such a command may have
// no access to the data directory. Then it checks the file of cfg, and note
// says that it could not look for a sent Caddyfile. The gateway itself
// never does that: it uses IngressFor.
func IngressForCommand(cfg *config.Site, dataDir string) (ing *caddymod.Ingress, note string, err error) {
	sent, err := SentCaddyfile(dataDir)
	if errors.Is(err, os.ErrPermission) {
		note = "no access to the data directory " + dataDir + ", so this checks " + cfg.Ingress.Caddyfile + ". If a Caddyfile was sent with schild ingress load, that one is in force and is not checked here: run the command as the user of schild or as root"
		sent, err = nil, nil
	}
	if err != nil {
		return nil, "", err
	}
	ing, err = ingressFor(cfg, dataDir, sent)
	return ing, note, err
}

// ingressFor is IngressFor with body in place of the file's text (nil: the
// file).
func ingressFor(cfg *config.Site, dataDir string, body []byte) (*caddymod.Ingress, error) {
	return caddymod.PrepareIngress(caddymod.IngressOptions{Caddyfile: cfg.Ingress.Caddyfile, Body: body, Storage: cfg.Ingress.CaddyStorage, ExposeServerHeaders: cfg.Ingress.ExposeServerHeaders,
		DefaultStorage: caddymod.DefaultStorage(dataDir), Unprotected: cfg.Ingress.UnprotectedSites, TrustedProxies: cfg.Ingress.TrustedProxies,
		Cluster: cfg.Cluster.Enabled, Grace: cfg.Cluster.Drain.Grace()})
}

func listen(s *http.Server, name string) error {
	if err := s.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return fmt.Errorf("%s listener %s: %w", name, s.Addr, err)
	}
	return nil
}

const (
	dashboardAnyInterfaceEnv = "SCHILD_DASHBOARD_ANY_INTERFACE"
	metricsAnyInterfaceEnv   = "SCHILD_METRICS_ANY_INTERFACE"
)

func unspecifiedAddr(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	if host == "" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsUnspecified()
}

// listenDashboard serves the dashboard listener. When dashboard.tls is set it
// serves TLS 1.3 using the same certificate loader as the integration API;
// otherwise an unspecified address (0.0.0.0 / [::] / :port) requires
// SCHILD_DASHBOARD_ANY_INTERFACE=1 both inside and outside a container (ADR-0007).
func listenDashboard(s *http.Server, tlsCfg config.DashboardTLS, log *slog.Logger) error {
	if !tlsCfg.On() {
		if unspecifiedAddr(s.Addr) {
			if os.Getenv(dashboardAnyInterfaceEnv) != "1" {
				return fmt.Errorf("dashboard listener %s: listen.dashboard names every interface without dashboard.tls; use 127.0.0.1, set dashboard.tls, or set %s=1 only when the port is not reachable from outside (e.g. published on 127.0.0.1 of the host)", s.Addr, dashboardAnyInterfaceEnv)
			}
			if log != nil {
				log.Warn("dashboard listening in plain HTTP on every interface (SCHILD_DASHBOARD_ANY_INTERFACE=1): you are responsible for keeping this port unreachable from outside (e.g. published on 127.0.0.1 of the host only)", "listen", s.Addr)
			}
		}
		return listen(s, "dashboard")
	}
	ln, err := net.Listen("tcp", s.Addr)
	if err != nil {
		return fmt.Errorf("dashboard listener %s: %w", s.Addr, err)
	}
	ln, err = wrapTLSListener(ln, tlsCfg.CertFile, tlsCfg.KeyFile)
	if err != nil {
		return fmt.Errorf("dashboard listener %s: %w", s.Addr, err)
	}
	if err := s.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return fmt.Errorf("dashboard listener %s: %w", s.Addr, err)
	}
	return nil
}

// checkMetricsListener enforces the unspecified-address guard for listen.metrics
// (ADR-0007): 0.0.0.0 / [::] / :port require SCHILD_METRICS_ANY_INTERFACE=1.
func checkMetricsListener(addr string, log *slog.Logger) error {
	if !unspecifiedAddr(addr) {
		return nil
	}
	if os.Getenv(metricsAnyInterfaceEnv) != "1" {
		return fmt.Errorf("metrics listener %s: listen.metrics names every interface; use 127.0.0.1, a VPN address, or set %s=1 only when the port is not reachable from outside (e.g. published on 127.0.0.1 of the host)", addr, metricsAnyInterfaceEnv)
	}
	if log != nil {
		log.Warn("metrics listening on every interface (SCHILD_METRICS_ANY_INTERFACE=1): you are responsible for keeping this port unreachable from outside (e.g. published on 127.0.0.1 of the host only)", "listen", addr)
	}
	return nil
}

// listenMetrics serves the Prometheus metrics and readiness listener (listen.metrics).
func listenMetrics(s *http.Server, log *slog.Logger) error {
	if err := checkMetricsListener(s.Addr, log); err != nil {
		return err
	}
	return listen(s, "metrics")
}

// listenHealth serves the readiness listener (listen.health).
func listenHealth(s *http.Server) error {
	ln, err := net.Listen("tcp", s.Addr)
	if err != nil {
		return fmt.Errorf("health listener %s: %w", s.Addr, err)
	}
	if err := s.Serve(HealthListener(ln)); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return fmt.Errorf("health listener %s: %w", s.Addr, err)
	}
	return nil
}

// HealthListener wraps the listener of listen.health so that a connection
// may start with a PROXY protocol header (version 1 or 2). A layer 4
// balancer that sends the PROXY protocol to its targets sends the header on
// its health check as well, and a plain HTTP server answers it with 400, so
// the balancer takes every gateway for down (seen at a Hetzner load
// balancer, 2026-12-04). The header is read and dropped: the listener
// answers ready or not ready and nothing else, so the address a header names
// is used for nothing and needs no list of allowed senders. A connection
// without a header is served as before.
func HealthListener(ln net.Listener) net.Listener {
	return &proxyproto.Listener{
		Listener:          ln,
		ReadHeaderTimeout: 10 * time.Second,
		ConnPolicy: func(proxyproto.ConnPolicyOptions) (proxyproto.Policy, error) {
			return proxyproto.IGNORE, nil
		},
	}
}

// HealthHandler returns the HTTP handler for the optional dedicated
// load-balancer readiness listener (listen.health). It serves only /health,
// /readyz (reflecting a.Gate.Ready(): 200 when in service, 503 while draining
// or clock-skewed) and /healthz (process liveness). It never exposes /metrics,
// the dashboard or any control API.
func (a *App) HealthHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = w.Write([]byte("ok\n"))
	})
	mux.HandleFunc("GET /readyz", a.readiness)
	mux.HandleFunc("GET /health", a.readiness)
	return mux
}

func (a *App) readiness(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	if !a.Gate.Ready() {
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte("not ready\n"))
		return
	}
	_, _ = w.Write([]byte("ok\n"))
}

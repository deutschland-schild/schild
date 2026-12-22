package app

import (
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"time"

	"github.com/deutschland-schild/schild/contract/config"
	"github.com/deutschland-schild/schild/gateway/internal/hotpath/caddymod"
	"github.com/pires/go-proxyproto"
)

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

func listen(name, addr string) (net.Listener, error) {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("%s listener %s: %w", name, addr, err)
	}
	return ln, nil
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

// listenDashboard opens the dashboard listener: TLS 1.3 with the certificate
// loader of the integration API when dashboard.tls is set. Without it an
// unspecified address (0.0.0.0 / [::] / :port) requires
// SCHILD_DASHBOARD_ANY_INTERFACE=1 both inside and outside a container (ADR-0007).
func listenDashboard(addr string, tlsCfg config.DashboardTLS, log *slog.Logger) (net.Listener, error) {
	if !tlsCfg.On() {
		if err := checkDashboardAddr(addr); err != nil {
			return nil, err
		}
		if unspecifiedAddr(addr) && log != nil {
			log.Warn("dashboard listening in plain HTTP on every interface (SCHILD_DASHBOARD_ANY_INTERFACE=1): you are responsible for keeping this port unreachable from outside (e.g. published on 127.0.0.1 of the host only)", "listen", addr)
		}
		return listen("dashboard", addr)
	}
	ln, err := listen("dashboard", addr)
	if err != nil {
		return nil, err
	}
	tln, err := wrapTLSListener(ln, tlsCfg.CertFile, tlsCfg.KeyFile)
	if err != nil {
		_ = ln.Close()
		return nil, fmt.Errorf("dashboard listener %s: %w", addr, err)
	}
	return tln, nil
}

// checkDashboardAddr refuses plain HTTP on every interface without the
// switch.
func checkDashboardAddr(addr string) error {
	if unspecifiedAddr(addr) && os.Getenv(dashboardAnyInterfaceEnv) != "1" {
		return fmt.Errorf("dashboard listener %s: listen.dashboard names every interface without dashboard.tls; use 127.0.0.1, set dashboard.tls, or set %s=1 only when the port is not reachable from outside (e.g. published on 127.0.0.1 of the host)", addr, dashboardAnyInterfaceEnv)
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

// listenMetrics opens the Prometheus metrics and readiness listener (listen.metrics).
func listenMetrics(addr string, log *slog.Logger) (net.Listener, error) {
	if err := checkMetricsListener(addr, log); err != nil {
		return nil, err
	}
	return listen("metrics", addr)
}

// listenHealth opens the readiness listener (listen.health).
func listenHealth(addr string) (net.Listener, error) {
	ln, err := listen("health", addr)
	if err != nil {
		return nil, err
	}
	return HealthListener(ln), nil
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

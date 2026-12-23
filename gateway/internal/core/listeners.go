package core

import (
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"time"

	"github.com/deutschland-schild/schild/contract/config"
	"github.com/deutschland-schild/schild/gateway/internal/core/caddymodule"
	"github.com/deutschland-schild/schild/gateway/internal/lib/listenaddr"
	"github.com/pires/go-proxyproto"
)

// PrepareIngress adapts and checks the Caddyfile of schild.yaml (ADR-0014).
func (gw *Gateway) PrepareIngress() (*caddymodule.Ingress, error) {
	return IngressFor(gw.Config(), gw.dataDir)
}

// IngressFor adapts and checks the Caddyfile of cfg with the routes of the
// data directory. The default storage root is <dataDir>/caddy.
func IngressFor(cfg *config.Site, dataDir string) (*caddymodule.Ingress, error) {
	ing, _, err := IngressForCommand(cfg, dataDir)
	return ing, err
}

// IngressForCommand is IngressFor for a command that only checks (schild
// ingress validate, schild preflight). note says what it could not look at,
// for example because its user has no access to the data directory.
func IngressForCommand(cfg *config.Site, dataDir string) (ing *caddymodule.Ingress, note string, err error) {
	additional, err := additionalFor(cfg, dataDir)
	if errors.Is(err, errKeptCaddyfile) {
		return nil, "", err
	}
	if err != nil {
		note = err.Error()
	}
	if additional == "" {
		ing, err = ingressFor(cfg, dataDir, nil)
		return ing, note, err
	}
	text, err := os.ReadFile(cfg.Ingress.Caddyfile)
	if err != nil {
		return nil, note, err
	}
	ing, err = ingressFor(cfg, dataDir, withAdditional(text, additional))
	return ing, note, err
}

// ingressFor is IngressFor with body in place of the file's text (nil: the
// file).
func ingressFor(cfg *config.Site, dataDir string, body []byte) (*caddymodule.Ingress, error) {
	return caddymodule.PrepareIngress(caddymodule.IngressOptions{Caddyfile: cfg.Ingress.Caddyfile, Body: body, Storage: cfg.Ingress.CaddyStorage, ExposeServerHeaders: cfg.Ingress.ExposeServerHeaders,
		DefaultStorage: caddymodule.DefaultStorage(dataDir), Unprotected: cfg.Ingress.UnprotectedSites, TrustedProxies: cfg.Ingress.TrustedProxies,
		Cluster: cfg.Cluster.Enabled, Grace: cfg.Cluster.Drain.Grace()})
}

func listen(name, addr string) (net.Listener, error) {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("%s listener %s: %w", name, addr, err)
	}
	return ln, nil
}

const metricsAnyInterfaceEnv = "SCHILD_METRICS_ANY_INTERFACE"

// checkMetricsListener enforces the unspecified-address guard for listen.metrics
// (ADR-0007): 0.0.0.0 / [::] / :port require SCHILD_METRICS_ANY_INTERFACE=1.
func checkMetricsListener(addr string, log *slog.Logger) error {
	if !listenaddr.EveryInterface(addr) {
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
func (gw *Gateway) HealthHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = w.Write([]byte("ok\n"))
	})
	mux.HandleFunc("GET /readyz", gw.readiness)
	mux.HandleFunc("GET /health", gw.readiness)
	return mux
}

func (gw *Gateway) readiness(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	if !gw.Gate.Ready() {
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte("not ready\n"))
		return
	}
	_, _ = w.Write([]byte("ok\n"))
}

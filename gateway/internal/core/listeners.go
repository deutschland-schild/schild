package core

import (
	"fmt"
	"net"
	"net/http"
	"time"

	"github.com/deutschland-schild/schild/gateway/internal/core/caddy_config"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/pires/go-proxyproto"
)

// PrepareIngress adapts and checks the Caddyfile of schild.yaml (ADR-0014).
func (gw *Gateway) PrepareIngress() (*caddy_config.Ingress, error) {
	return caddy_config.CheckCaddyfile(gw.Config(), gw.dataDir, gw.opts.Modules.Factories)
}

// listenHealth opens the readiness listener (listen.health).
func listenHealth(addr string) (net.Listener, error) {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("health listener %s: %w", addr, err)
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
// /readyz (reflecting TakesRequests.Ready: 200 when in service, 503 while draining
// or clock-skewed) and /healthz (process liveness). It never exposes /metrics,
// the dashboard or any control API.
func (gw *Gateway) HealthHandler() http.Handler {
	return modules.HealthHandler(func() modules.TakesRequests { return gw.modules.Load().takesRequests })
}

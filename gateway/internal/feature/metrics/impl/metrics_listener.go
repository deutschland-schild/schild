package impl

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"time"

	"github.com/prometheus/client_golang/prometheus/promhttp"

	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/lib/listenaddr"
	"github.com/deutschland-schild/schild/gateway/internal/lib/own_listener"
)

// anyInterfaceEnv allows a listener on every interface (ADR-0007).
const anyInterfaceEnv = "SCHILD_METRICS_ANY_INTERFACE"

// CheckListener refuses an address on every interface without anyInterfaceEnv.
func CheckListener(addr string) error {
	if !listenaddr.EveryInterface(addr) || os.Getenv(anyInterfaceEnv) == "1" {
		return nil
	}
	return fmt.Errorf("metrics.listen %s names every interface; use 127.0.0.1, a VPN address, or set %s=1 only when the port is not reachable from outside (e.g. published on 127.0.0.1 of the host)", addr, anyInterfaceEnv)
}

// Load opens the port, so that an address in use refuses the config. Start serves on it.
func (s *MetricsService) Load(context.Context) error {
	if s.core.NoListeners {
		return nil
	}
	ln, err := own_listener.Listen(s.settings.Listen)
	if err != nil {
		return fmt.Errorf("metrics.listen %s: %w", s.settings.Listen, err)
	}
	s.listener = ln
	s.core.AtConfigEnd(ln.Close) // a refused config never comes to Stop
	return nil
}

// Start answers on the port. Requests of the websites are not affected when it ends early.
func (s *MetricsService) Start() {
	if s.listener == nil {
		return
	}
	if !listenaddr.Loopback(s.settings.Listen) {
		s.core.Log.Warn("metrics listener is not on loopback: /metrics is unauthenticated and exposes operational metadata. Bind metrics.listen to 127.0.0.1 or restrict the port to an internal/VPN network", "listen", s.settings.Listen)
	}
	s.server = &http.Server{Handler: s.Handler(), ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 2 * time.Minute}
	go func() {
		if err := s.server.Serve(s.listener); err != nil && !errors.Is(err, http.ErrServerClosed) && !errors.Is(err, net.ErrClosed) {
			s.core.Log.Error("metrics listener stopped (request handling is not affected)", "addr", s.settings.Listen, "err", err)
		}
	}()
}

// EndCalls waits for the calls that run.
func (s *MetricsService) EndCalls(ctx context.Context) {
	if s.server != nil {
		_ = s.server.Shutdown(ctx)
	}
}

func (s *MetricsService) Stop() {
	if s.server != nil {
		own_listener.StopServer(s.listener, s.server)
	}
}

// Handler answers GET /metrics, and like the health listener of the core GET /healthz and
// GET /readyz.
func (s *MetricsService) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.Handle("GET /metrics", promhttp.HandlerFor(s.counters.Reg, promhttp.HandlerOpts{}))
	mux.Handle("GET /", modules.HealthHandler(func() modules.TakesRequests { return s.takesRequests }))
	return mux
}

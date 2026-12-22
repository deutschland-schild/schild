package impl

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"time"

	"github.com/deutschland-schild/schild/contract/config"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/feature/dashboard"
	"github.com/deutschland-schild/schild/gateway/internal/lib/listenaddr"
	"github.com/deutschland-schild/schild/gateway/internal/lib/tlslisten"
)

// dashboardListener is the bound address of one config, and its server from Start
// on.
type dashboardListener struct {
	ln  net.Listener
	srv *http.Server
}

// listenDashboard binds listen.dashboard: TLS 1.3 with the certificate loader of
// the integration API when dashboard.tls is set. Without it an unspecified address
// (0.0.0.0 / [::] / :port) requires SCHILD_DASHBOARD_ANY_INTERFACE=1 both inside
// and outside a container (ADR-0007).
func listenDashboard(listen func(addr string) (net.Listener, error), addr string, tlsCfg config.DashboardTLS, log *slog.Logger) (*dashboardListener, error) {
	if err := dashboard.CheckListenAddress(addr, tlsCfg); err != nil {
		return nil, err
	}
	ln, err := listen(addr)
	if err != nil {
		return nil, fmt.Errorf("dashboard listener %s: %w", addr, err)
	}
	if !tlsCfg.On() {
		if listenaddr.EveryInterface(addr) {
			log.Warn("dashboard listening in plain HTTP on every interface (SCHILD_DASHBOARD_ANY_INTERFACE=1): you are responsible for keeping this port unreachable from outside (e.g. published on 127.0.0.1 of the host only)", "listen", addr)
		}
		return &dashboardListener{ln: ln}, nil
	}
	tln, err := tlslisten.Wrap(ln, tlsCfg.CertFile, tlsCfg.KeyFile)
	if err != nil {
		_ = ln.Close()
		return nil, fmt.Errorf("dashboard listener %s: %w", addr, err)
	}
	return &dashboardListener{ln: tln}, nil
}

// Start serves the dashboard on the address NewDashboardService bound.
func (s *DashboardService) Start() {
	l := s.listener
	if l == nil {
		return
	}
	dashboard.WarnExposed(s.Log, s.Config())
	l.srv = &http.Server{Addr: s.Listen, Handler: s.Handler(), ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 2 * time.Minute}
	go func() {
		err := l.srv.Serve(l.ln)
		select {
		case <-s.stopping:
			return
		default:
		}
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			s.Log.Error("listener stopped (request handling is not affected)", "listener", "dashboard", "addr", s.Listen, "err", err)
		}
	}()
}

// EndCalls waits for the calls that run (modules.AnswersCalls).
func (s *DashboardService) EndCalls(ctx context.Context) {
	s.endStreams()
	if l := s.listener; l != nil && l.srv != nil {
		_ = l.srv.Shutdown(ctx)
	}
}

// Stop ends the listener. Calls on their way get their answer; the live streams
// end, and the browser opens them again.
func (s *DashboardService) Stop() {
	s.endStreams()
	if l := s.listener; l != nil && l.srv != nil {
		modules.StopServer(l.ln, l.srv)
	}
}

func (s *DashboardService) endStreams() { s.stopOnce.Do(func() { close(s.stopping) }) }

// Discard gives back the address of a config that was refused before Start. After
// Start it does nothing.
func (s *DashboardService) Discard() {
	if l := s.listener; l != nil && l.srv == nil {
		_ = l.ln.Close()
	}
}

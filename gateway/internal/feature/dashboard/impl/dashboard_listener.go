package impl

import (
	"fmt"
	"log/slog"
	"net"
	"net/http"

	"github.com/deutschland-schild/schild/contract/config"
	"github.com/deutschland-schild/schild/gateway/internal/feature/dashboard"
	"github.com/deutschland-schild/schild/gateway/internal/lib/listenaddr"
	"github.com/deutschland-schild/schild/gateway/internal/lib/tlslisten"
)

// dashboardListener is the bound address of one config, and its server from Start
// on.
type dashboardListener struct {
	bound  net.Listener
	server *http.Server
}

// listenDashboard binds listen.dashboard: TLS 1.3 with the certificate loader of
// the integration API when dashboard.tls is set. Without it an unspecified address
// (0.0.0.0 / [::] / :port) requires SCHILD_DASHBOARD_ANY_INTERFACE=1 both inside
// and outside a container (ADR-0007).
func listenDashboard(listen func(addr string) (net.Listener, error), addr string, tlsCfg config.DashboardTLS, log *slog.Logger) (*dashboardListener, error) {
	if err := dashboard.CheckListenAddress(addr, tlsCfg); err != nil {
		return nil, err
	}
	plain, err := listen(addr)
	if err != nil {
		return nil, fmt.Errorf("dashboard listener %s: %w", addr, err)
	}
	if !tlsCfg.On() {
		if listenaddr.EveryInterface(addr) {
			log.Warn("dashboard listening in plain HTTP on every interface (SCHILD_DASHBOARD_ANY_INTERFACE=1): you are responsible for keeping this port unreachable from outside (e.g. published on 127.0.0.1 of the host only)", "listen", addr)
		}
		return &dashboardListener{bound: plain}, nil
	}
	encrypted, err := tlslisten.Wrap(plain, tlsCfg.CertFile, tlsCfg.KeyFile)
	if err != nil {
		_ = plain.Close()
		return nil, fmt.Errorf("dashboard listener %s: %w", addr, err)
	}
	return &dashboardListener{bound: encrypted}, nil
}

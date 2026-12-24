package impl

import (
	"fmt"
	"log/slog"
	"net"
	"net/http"

	"github.com/deutschland-schild/schild/gateway/internal/feature/dashboard"
	"github.com/deutschland-schild/schild/gateway/internal/feature/dashboard/config"
	"github.com/deutschland-schild/schild/gateway/internal/lib/listenaddr"
	"github.com/deutschland-schild/schild/gateway/internal/lib/own_listener"
	"github.com/deutschland-schild/schild/gateway/internal/lib/tlslisten"
)

// dashboardListener is the bound address of one config, and its server from Start
// on.
type dashboardListener struct {
	bound  net.Listener
	server *http.Server
}

// listenDashboard binds dashboard.listen: TLS 1.3 with the certificate loader of
// the integration API when dashboard.tls is set. Without it an unspecified address
// (0.0.0.0 / [::] / :port) requires SCHILD_DASHBOARD_ANY_INTERFACE=1 both inside
// and outside a container (ADR-0007).
func listenDashboard(l dashboard.Listener, log *slog.Logger) (*dashboardListener, error) {
	if err := dashboard.CheckListenAddress(l); err != nil {
		return nil, err
	}
	plain, err := own_listener.Listen(l.Address)
	if err != nil {
		return nil, fmt.Errorf("dashboard listener %s: %w", l.Address, err)
	}
	if !l.TLS() {
		if listenaddr.EveryInterface(l.Address) {
			log.Warn("dashboard listening in plain HTTP on every interface (SCHILD_DASHBOARD_ANY_INTERFACE=1): you are responsible for keeping this port unreachable from outside (e.g. published on 127.0.0.1 of the host only)", "listen", l.Address)
		}
		return &dashboardListener{bound: plain}, nil
	}
	encrypted, err := tlslisten.Wrap(plain, l.CertFile, l.KeyFile)
	if err != nil {
		_ = plain.Close()
		return nil, fmt.Errorf("dashboard listener %s: %w", l.Address, err)
	}
	return &dashboardListener{bound: encrypted}, nil
}

// ListenerOf is the listener of these settings, with the defaults for what is not set.
func ListenerOf(settings config.DashboardConfig) dashboard.Listener {
	settings.SetDefaults()
	return dashboard.Listener{Enabled: *settings.Enabled, Address: settings.Listen, CertFile: settings.TLS.CertFile, KeyFile: settings.TLS.KeyFile}
}

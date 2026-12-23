// Package caddymodule registers the module schild.dashboard with Caddy. A build
// that does not import it has no dashboard, and starts only with dashboard.enabled
// false in schild.yaml.
package caddymodule

import (
	"context"

	"github.com/caddyserver/caddy/v2"
	"github.com/deutschland-schild/schild/gateway/internal/core/command_line"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/core/state_pool"
	"github.com/deutschland-schild/schild/gateway/internal/feature/dashboard/impl"
)

func init() {
	caddy.RegisterModule(new(DashboardServiceFactory))
	command_line.Register(impl.DashboardCommand)
}

// dashboardStates holds the state of each running gateway, by its database. It
// outlives a reload (impl.DashboardState says why).
var dashboardStates = state_pool.New[*impl.DashboardState]()

// DashboardServiceFactory is the Caddy module schild.dashboard. Caddy makes an empty
// one for every config, and Build makes the DashboardService that runs.
type DashboardServiceFactory struct{}

// CaddyModule gives the module its name in the config, schild.dashboard.
func (*DashboardServiceFactory) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{ID: "schild.dashboard", New: func() caddy.Module { return new(DashboardServiceFactory) }}
}

// Build makes the dashboard of one config. It has its address from here on, and
// serves it from Start on.
func (*DashboardServiceFactory) Build(_ context.Context, c modules.SchildCore) (modules.SchildService, error) {
	s, err := impl.NewDashboardService(c, dashboardStates.Take(c, impl.NewDashboardState))
	if err != nil {
		return nil, err // not s: a nil pointer is no nil interface
	}
	c.AtConfigEnd(func() error {
		s.Discard()
		return nil
	})
	return s, nil
}

var _ modules.SchildServiceFactory = (*DashboardServiceFactory)(nil)

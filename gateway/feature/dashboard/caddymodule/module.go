// Package caddymodule registers the module schild.dashboard with Caddy. A build
// that does not import it has no dashboard.
package caddymodule

import (
	"context"

	"github.com/caddyserver/caddy/v2"

	"github.com/deutschland-schild/schild/gateway/core/command_line"
	"github.com/deutschland-schild/schild/gateway/core/modules"
	"github.com/deutschland-schild/schild/gateway/core/state_pool"
	"github.com/deutschland-schild/schild/gateway/feature/dashboard"
	"github.com/deutschland-schild/schild/gateway/feature/dashboard/config"
	"github.com/deutschland-schild/schild/gateway/feature/dashboard/internal"
	"github.com/deutschland-schild/schild/gateway/feature/dashboard/internal/dashboard_tables"
	"github.com/deutschland-schild/schild/gateway/feature/preflight"
	"github.com/deutschland-schild/schild/gateway/feature/storage/table_definitions"
	"github.com/deutschland-schild/schild/gateway/internal/core/caddy_config"
)

func init() {
	caddy.RegisterModule(new(DashboardServiceFactory))
	command_line.Register(internal.DashboardCommand)
	table_definitions.Register(dashboard_tables.Tables())
}

// dashboardStates holds the state of each running gateway, by its database. It
// outlives a reload (internal.DashboardState says why).
var dashboardStates = state_pool.New[*internal.DashboardState]()

// DashboardServiceFactory is the Caddy module schild.dashboard. Caddy makes one
// for every config and fills in its settings, and Build makes the DashboardService that
// runs.
type DashboardServiceFactory struct {
	// The settings: Caddy fills the fields from the JSON of the module, by their
	// json tags. An unknown key is refused.
	config.DashboardConfig
}

// CaddyModule gives the module its name in the config, schild.dashboard.
func (*DashboardServiceFactory) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{ID: "schild.dashboard", New: func() caddy.Module { return new(DashboardServiceFactory) }}
}

func (m *DashboardServiceFactory) Provision(caddy.Context) error {
	m.SetDefaults()
	return nil
}

func (m *DashboardServiceFactory) Validate() error { return m.Check() }

// Listener is known before Build, so that a config with a website on the address is
// refused before anything of it runs. Without Provision it is the default.
func (m *DashboardServiceFactory) Listener() dashboard.Listener {
	return internal.ListenerOf(m.DashboardConfig)
}

// ReadListener does not look at the settings of m.
func (*DashboardServiceFactory) ReadListener(path string) (dashboard.Listener, error) {
	var settings config.DashboardConfig
	if err := caddy_config.ModuleSettings(path, "dashboard", &settings); err != nil {
		return dashboard.Listener{}, err
	}
	settings.SetDefaults()
	if err := settings.Check(); err != nil {
		return dashboard.Listener{}, err
	}
	return internal.ListenerOf(settings), nil
}

func (m *DashboardServiceFactory) PreflightChecks() preflight.Checks {
	return internal.PreflightChecks(m)
}

func (m *DashboardServiceFactory) OwnListener() modules.OwnListener {
	l := m.Listener()
	return modules.OwnListener{Setting: "dashboard.listen", Address: l.Address, Opens: l.Enabled}
}

// CheckOwnListener refuses an address and a certificate the dashboard could not open.
func (m *DashboardServiceFactory) CheckOwnListener() error {
	return internal.CheckListener(m.Listener())
}

// Build makes the dashboard of one config. It has its address from here on, and
// serves it from Start on.
func (m *DashboardServiceFactory) Build(_ context.Context, c modules.SchildCore) (modules.SchildService, error) {
	s, err := internal.NewDashboardService(m.DashboardConfig, c, dashboardStates.Take(c, internal.NewDashboardState))
	if err != nil {
		return nil, err // not s: a nil pointer is no nil interface
	}
	c.AtConfigEnd(func() error {
		s.Discard()
		return nil
	})
	return s, nil
}

var (
	_ modules.SchildServiceFactory      = (*DashboardServiceFactory)(nil)
	_ dashboard.ReadsListener           = (*DashboardServiceFactory)(nil)
	_ preflight.ProvidesPreflightChecks = (*DashboardServiceFactory)(nil)
	_ modules.ProvidesOwnListener       = (*DashboardServiceFactory)(nil)
	_ modules.ChecksOwnListener         = (*DashboardServiceFactory)(nil)
	_ caddy.Provisioner                 = (*DashboardServiceFactory)(nil)
	_ caddy.Validator                   = (*DashboardServiceFactory)(nil)
)

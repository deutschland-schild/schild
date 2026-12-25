// Package caddymodule registers the integration API with Caddy, as schild.integrationapi. A
// build that does not import it has no integration API.
package caddymodule

import (
	"context"

	"github.com/caddyserver/caddy/v2"

	"github.com/deutschland-schild/schild/gateway/internal/core/command_line"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/core/state_pool"
	"github.com/deutschland-schild/schild/gateway/internal/feature/integrationapi/config"
	"github.com/deutschland-schild/schild/gateway/internal/feature/integrationapi/impl"
)

func init() {
	caddy.RegisterModule(new(IntegrationAPIServiceFactory))
	command_line.Register(impl.PortalCommand)
}

// integrationAPIStates holds what was counted of the limits: a reload gives nobody a new one.
var integrationAPIStates = state_pool.New[*impl.IntegrationAPIState]()

// IntegrationAPIServiceFactory is the Caddy module schild.integrationapi. Caddy makes one
// for every config and fills in its settings, and Build makes the IntegrationAPIService
// that runs.
type IntegrationAPIServiceFactory struct {
	// The settings: Caddy fills the fields from the JSON of the module, by their
	// json tags. An unknown key is refused.
	config.IntegrationAPIConfig
}

// CaddyModule gives the module its name in the config, schild.integrationapi.
func (*IntegrationAPIServiceFactory) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{ID: "schild.integrationapi", New: func() caddy.Module { return new(IntegrationAPIServiceFactory) }}
}

func (m *IntegrationAPIServiceFactory) Provision(caddy.Context) error {
	m.SetDefaults()
	return nil
}

func (m *IntegrationAPIServiceFactory) Validate() error { return m.Check() }

// OwnListener: while the API is off, its address is free for others.
func (m *IntegrationAPIServiceFactory) OwnListener() modules.OwnListener {
	if !m.Enabled {
		return modules.OwnListener{}
	}
	return modules.OwnListener{Setting: "integrationapi.listen", Address: m.Listen, Opens: true}
}

func (m *IntegrationAPIServiceFactory) Build(_ context.Context, c modules.SchildCore) (modules.SchildService, error) {
	return impl.NewIntegrationAPIService(m.IntegrationAPIConfig, c, integrationAPIStates.Take(c, impl.NewIntegrationAPIState)), nil
}

var (
	_ modules.SchildServiceFactory = (*IntegrationAPIServiceFactory)(nil)
	_ modules.ProvidesOwnListener  = (*IntegrationAPIServiceFactory)(nil)
	_ caddy.Provisioner            = (*IntegrationAPIServiceFactory)(nil)
	_ caddy.Validator              = (*IntegrationAPIServiceFactory)(nil)
)

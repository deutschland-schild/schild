// Package caddymodule registers the integration API with Caddy, as schild.integration_api. A
// build that does not import it has no integration API.
package caddymodule

import (
	"context"

	"github.com/caddyserver/caddy/v2"

	"github.com/deutschland-schild/schild/gateway/core/command_line"
	"github.com/deutschland-schild/schild/gateway/core/modules"
	"github.com/deutschland-schild/schild/gateway/core/state_pool"
	"github.com/deutschland-schild/schild/gateway/feature/integration_api/config"
	"github.com/deutschland-schild/schild/gateway/feature/integration_api/internal"
)

func init() {
	caddy.RegisterModule(new(IntegrationAPIServiceFactory))
	command_line.Register(internal.PortalCommand)
}

// integrationAPIStates holds what was counted of the limits: a reload gives nobody a new one.
var integrationAPIStates = state_pool.New[*internal.IntegrationAPIState]()

// IntegrationAPIServiceFactory is the Caddy module schild.integration_api. Caddy makes one
// for every config and fills in its settings, and Build makes the IntegrationAPIService
// that runs.
type IntegrationAPIServiceFactory struct {
	// The settings: Caddy fills the fields from the JSON of the module, by their
	// json tags. An unknown key is refused.
	config.IntegrationAPIConfig
}

// CaddyModule gives the module its name in the config, schild.integration_api.
func (*IntegrationAPIServiceFactory) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{ID: "schild.integration_api", New: func() caddy.Module { return new(IntegrationAPIServiceFactory) }}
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
	return modules.OwnListener{Setting: "integration_api.listen", Address: m.Listen, Opens: true}
}

func (m *IntegrationAPIServiceFactory) Build(_ context.Context, c modules.SchildCore) (modules.SchildService, error) {
	return internal.NewIntegrationAPIService(m.IntegrationAPIConfig, c, integrationAPIStates.Take(c, internal.NewIntegrationAPIState)), nil
}

var (
	_ modules.SchildServiceFactory = (*IntegrationAPIServiceFactory)(nil)
	_ modules.ProvidesOwnListener  = (*IntegrationAPIServiceFactory)(nil)
	_ caddy.Provisioner            = (*IntegrationAPIServiceFactory)(nil)
	_ caddy.Validator              = (*IntegrationAPIServiceFactory)(nil)
)

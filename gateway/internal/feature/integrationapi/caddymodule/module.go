// Package caddymodule registers the integration API with Caddy. A build that
// does not import it has no integration API.
package caddymodule

import (
	"context"

	"github.com/caddyserver/caddy/v2"

	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/core/state_pool"
	integrationapi "github.com/deutschland-schild/schild/gateway/internal/feature/integrationapi/impl"
)

func init() {
	caddy.RegisterModule(new(IntegrationAPIModule))
}

// limits holds the counted calls and changes of each running gateway, by its
// database. They outlive a reload, the rest of the module does not.
var limits = state_pool.New[*integrationapi.IntegrationAPIState]()

// IntegrationAPIModule is the Caddy module schild.integrationapi.
type IntegrationAPIModule struct{}

// CaddyModule gives the module its name in the config, schild.integrationapi.
func (*IntegrationAPIModule) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{ID: "schild.integrationapi", New: func() caddy.Module { return new(IntegrationAPIModule) }}
}

// Build makes the integration API of one config. The calls and changes already counted
// come from the config before, so a reload gives nobody a new limit.
func (*IntegrationAPIModule) Build(_ context.Context, c modules.SchildCore) (modules.SchildService, error) {
	state := limits.Take(c, func() *integrationapi.IntegrationAPIState { return new(integrationapi.IntegrationAPIState) })
	return integrationapi.New(c, state), nil
}

var _ modules.SchildServiceFactory = (*IntegrationAPIModule)(nil)

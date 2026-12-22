// Package caddymodule registers the integration API with Caddy. A build that
// does not import it has no integration API.
package caddymodule

import (
	"context"

	"github.com/caddyserver/caddy/v2"

	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	integrationapi "github.com/deutschland-schild/schild/gateway/internal/feature/integrationapi/impl"
)

func init() {
	caddy.RegisterModule(Module{})
}

// Module is the Caddy module schild.integrationapi.
type Module struct{}

// CaddyModule implements caddy.Module.
func (Module) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{ID: "schild.integrationapi", New: func() caddy.Module { return new(Module) }}
}

// New implements modules.Module.
func (Module) New(_ context.Context, c modules.Core) (modules.Running, error) {
	return integrationapi.New(c), nil
}

var _ modules.Module = (*Module)(nil)

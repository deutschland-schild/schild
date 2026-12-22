// Package caddymodule registers the access lock with Caddy. A build that does
// not import it has no access lock and no maintenance mode.
package caddymodule

import (
	"context"

	"github.com/caddyserver/caddy/v2"

	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/feature/accesslock"
)

func init() {
	caddy.RegisterModule(Module{})
}

// Module is the Caddy module schild.accesslock.
type Module struct{}

// CaddyModule implements caddy.Module.
func (Module) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{ID: "schild.accesslock", New: func() caddy.Module { return new(Module) }}
}

// New implements modules.Module.
func (Module) New(ctx context.Context, c modules.Core) (modules.Running, error) {
	return accesslock.Open(ctx, c)
}

var _ modules.Module = (*Module)(nil)

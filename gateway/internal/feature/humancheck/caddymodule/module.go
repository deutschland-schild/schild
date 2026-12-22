// Package caddymodule registers the browser check with Caddy. A build that does
// not import it has no browser check and no Under Attack mode.
package caddymodule

import (
	"context"

	"github.com/caddyserver/caddy/v2"

	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/core/state_pool"
	"github.com/deutschland-schild/schild/gateway/internal/feature/humancheck"
)

func init() {
	caddy.RegisterModule(new(HumanCheckModule))
}

// gates holds the browser check of each running gateway, by its database: the
// keys and policies in force, the solutions already used and the counts. It
// outlives a reload, the rest of the module does not.
var gates = state_pool.New[*humancheck.HumanCheckState]()

type HumanCheckModule struct{}

// CaddyModule gives the module its name in the config, schild.humancheck.
func (*HumanCheckModule) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{ID: "schild.humancheck", New: func() caddy.Module { return new(HumanCheckModule) }}
}

// Build makes the browser check of one config. The keys, the policies in force and
// the solutions already used come from the config before.
func (*HumanCheckModule) Build(ctx context.Context, c modules.SchildCore) (modules.SchildService, error) {
	state, err := gates.TakeOrLoad(c, func() (*humancheck.HumanCheckState, error) { return humancheck.Load(ctx, c) })
	if err != nil {
		return nil, err
	}
	return humancheck.NewService(c, state), nil
}

var _ modules.SchildServiceFactory = (*HumanCheckModule)(nil)

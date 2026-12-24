// Package caddymodule registers the behaviour rules, the rate limits and the blocks of
// clients with Caddy, as schild.behaviour. A build that does not import it starts only
// when its Caddy config lists the modules to run, and so leaves this one out on purpose.
package caddymodule

import (
	"context"

	"github.com/caddyserver/caddy/v2"
	"github.com/deutschland-schild/schild/gateway/internal/core/command_line"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/core/state_pool"
	"github.com/deutschland-schild/schild/gateway/internal/feature/behaviour"
	"github.com/deutschland-schild/schild/gateway/internal/feature/behaviour/config"
	"github.com/deutschland-schild/schild/gateway/internal/feature/behaviour/for_preflight"
	"github.com/deutschland-schild/schild/gateway/internal/feature/behaviour/impl"
	"github.com/deutschland-schild/schild/gateway/internal/feature/preflight"
)

func init() {
	caddy.RegisterModule(new(BehaviourServiceFactory))
	command_line.Register(impl.FirewallCommand)
}

var behaviourStates = state_pool.New[*impl.BehaviourState]()

// BehaviourServiceFactory is the Caddy module schild.behaviour. Caddy makes one
// for every config and fills in its settings, and Build makes the BehaviourService that
// runs.
type BehaviourServiceFactory struct {
	// The settings: Caddy fills the fields from the JSON of the module, by their
	// json tags. An unknown key is refused.
	config.BehaviourConfig
}

// CaddyModule gives the module its name in the config, schild.behaviour.
func (*BehaviourServiceFactory) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{ID: "schild.behaviour", New: func() caddy.Module { return new(BehaviourServiceFactory) }}
}

func (m *BehaviourServiceFactory) Provision(caddy.Context) error {
	m.SetDefaults()
	return nil
}

func (m *BehaviourServiceFactory) Validate() error { return m.Check() }

// DroppedSettings is asked by commands of the host, which never build the module.
func (m *BehaviourServiceFactory) DroppedSettings(ctx context.Context, st behaviour.StoredValues) []string {
	return impl.DroppedSettings(ctx, st, m.BehaviourConfig)
}

func (m *BehaviourServiceFactory) PreflightChecks() preflight.Checks { return for_preflight.Checks(m) }

// Build takes over the blocks and counters of the config before.
func (m *BehaviourServiceFactory) Build(_ context.Context, c modules.SchildCore) (modules.SchildService, error) {
	state := behaviourStates.Take(c, func() *impl.BehaviourState { return impl.NewBehaviourState(c) })
	return impl.NewBehaviourService(m.BehaviourConfig, c, state), nil
}

var (
	_ modules.SchildServiceFactory  = (*BehaviourServiceFactory)(nil)
	_ caddy.Provisioner             = (*BehaviourServiceFactory)(nil)
	_ caddy.Validator               = (*BehaviourServiceFactory)(nil)
	_ preflight.HasPreflightChecks  = (*BehaviourServiceFactory)(nil)
	_ behaviour.ReadsStoredSettings = (*BehaviourServiceFactory)(nil)
)

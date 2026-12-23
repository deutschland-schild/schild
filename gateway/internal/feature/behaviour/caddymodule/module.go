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
	"github.com/deutschland-schild/schild/gateway/internal/feature/behaviour/impl"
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

// MergeSettings is asked before Build, and by commands of the host that never build it. It
// needs no Provision.
func (m *BehaviourServiceFactory) MergeSettings(stored behaviour.StoredSettings) (behaviour.SettingsInForce, error) {
	return impl.MergeSettings(m.BehaviourConfig, stored)
}

// Build takes over the blocks and counters of the config before.
func (m *BehaviourServiceFactory) Build(ctx context.Context, c modules.SchildCore) (modules.SchildService, error) {
	return impl.NewBehaviourService(m.BehaviourConfig, c, behaviourStates.Take(c, func() *impl.BehaviourState { return impl.NewBehaviourState(ctx, c) })), nil
}

var (
	_ modules.SchildServiceFactory = (*BehaviourServiceFactory)(nil)
	_ caddy.Provisioner            = (*BehaviourServiceFactory)(nil)
	_ caddy.Validator              = (*BehaviourServiceFactory)(nil)
	_ behaviour.MergesSettings     = (*BehaviourServiceFactory)(nil)
)

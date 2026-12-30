// Package caddymodule registers the behaviour rules, the rate limits and the blocks of
// clients with Caddy, as schild.behaviour. A build that does not import it starts only
// when its Caddy config lists the modules to run, and so leaves this one out on purpose.
package caddymodule

import (
	"context"

	"github.com/caddyserver/caddy/v2"
	"github.com/deutschland-schild/schild/gateway/core/command_line"
	"github.com/deutschland-schild/schild/gateway/core/modules"
	"github.com/deutschland-schild/schild/gateway/core/state_pool"
	"github.com/deutschland-schild/schild/gateway/feature/behaviour/config"
	"github.com/deutschland-schild/schild/gateway/feature/behaviour/internal"
	"github.com/deutschland-schild/schild/gateway/feature/behaviour/internal/behaviour_tables"
	"github.com/deutschland-schild/schild/gateway/feature/preflight"
	"github.com/deutschland-schild/schild/gateway/feature/storage/table_definitions"
)

func init() {
	caddy.RegisterModule(new(BehaviourServiceFactory))
	command_line.Register(internal.FirewallCommand)
	table_definitions.Register(behaviour_tables.Tables())
}

var behaviourStates = state_pool.New[*internal.BehaviourState]()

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

// PreflightChecks is asked by commands of the host, which never build the module.
func (m *BehaviourServiceFactory) PreflightChecks() preflight.Checks {
	return internal.PreflightChecks(&m.BehaviourConfig)
}

// Build takes over the blocks and counters of the config before.
func (m *BehaviourServiceFactory) Build(_ context.Context, c modules.SchildCore) (modules.SchildService, error) {
	state := behaviourStates.Take(c, func() *internal.BehaviourState { return internal.NewBehaviourState(c) })
	return internal.NewBehaviourService(m.BehaviourConfig, c, state), nil
}

var (
	_ modules.SchildServiceFactory      = (*BehaviourServiceFactory)(nil)
	_ caddy.Provisioner                 = (*BehaviourServiceFactory)(nil)
	_ caddy.Validator                   = (*BehaviourServiceFactory)(nil)
	_ preflight.ProvidesPreflightChecks = (*BehaviourServiceFactory)(nil)
)

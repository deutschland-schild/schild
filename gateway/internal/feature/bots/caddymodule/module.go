// Package caddymodule registers the bot catalogue with Caddy, as schild.bots.
package caddymodule

import (
	"context"

	"github.com/caddyserver/caddy/v2"

	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/core/state_pool"
	"github.com/deutschland-schild/schild/gateway/internal/feature/bots/config"
	"github.com/deutschland-schild/schild/gateway/internal/feature/bots/impl"
	"github.com/deutschland-schild/schild/gateway/internal/feature/monitoring"
)

func init() {
	caddy.RegisterModule(new(BotsServiceFactory))
}

var botsStates = state_pool.New[*impl.BotsState]()

// BotsServiceFactory is the Caddy module schild.bots. Caddy makes one for every config and
// fills in its settings, and Build makes the BotsService that runs.
type BotsServiceFactory struct {
	// The settings: Caddy fills the fields from the JSON of the module, by their
	// json tags. An unknown key is refused.
	config.BotsConfig
}

// CaddyModule gives the module its name in the config, schild.bots.
func (*BotsServiceFactory) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{ID: "schild.bots", New: func() caddy.Module { return new(BotsServiceFactory) }}
}

func (m *BotsServiceFactory) Provision(caddy.Context) error {
	m.SetDefaults()
	return nil
}

func (m *BotsServiceFactory) Validate() error { return m.Check() }

func (m *BotsServiceFactory) Build(_ context.Context, c modules.SchildCore) (modules.SchildService, error) {
	state := botsStates.Take(c, func() *impl.BotsState { return impl.NewBotsState(c.BotsNow) })
	monitoringOn := func() bool { return monitoring.SettingsOf(c).Enabled }
	s, err := impl.NewBotsService(m.BotsConfig, c.Config(), monitoringOn, c.Sites, c.BotsNow, c.Log, state)
	if err != nil {
		return nil, err // not s: a nil pointer is no nil interface
	}
	return s, nil
}

var (
	_ modules.SchildServiceFactory = (*BotsServiceFactory)(nil)
	_ caddy.Provisioner            = (*BotsServiceFactory)(nil)
	_ caddy.Validator              = (*BotsServiceFactory)(nil)
)

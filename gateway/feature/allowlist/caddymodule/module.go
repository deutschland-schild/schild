// Package caddymodule registers the allowlist with Caddy, as schild.allowlist.
package caddymodule

import (
	"context"

	"github.com/caddyserver/caddy/v2"
	"github.com/deutschland-schild/schild/gateway/core/command_line"
	"github.com/deutschland-schild/schild/gateway/core/modules"
	"github.com/deutschland-schild/schild/gateway/core/state_pool"
	"github.com/deutschland-schild/schild/gateway/feature/allowlist"
	"github.com/deutschland-schild/schild/gateway/feature/allowlist/config"
	"github.com/deutschland-schild/schild/gateway/feature/allowlist/internal"
	"github.com/deutschland-schild/schild/gateway/internal/core/caddy_config"
)

func init() {
	caddy.RegisterModule(new(AllowlistServiceFactory))
	command_line.Register(internal.AllowCommand)
}

var allowlistStates = state_pool.New[*internal.AllowlistState]()

// AllowlistServiceFactory is the Caddy module schild.allowlist. Caddy makes one for
// every config and fills in its settings, and Build makes the AllowlistService that runs.
type AllowlistServiceFactory struct {
	// The settings: Caddy fills the fields from the JSON of the module, by their
	// json tags. An unknown key is refused.
	config.AllowlistConfig
}

// CaddyModule gives the module its name in the config, schild.allowlist.
func (*AllowlistServiceFactory) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{ID: "schild.allowlist", New: func() caddy.Module { return new(AllowlistServiceFactory) }}
}

func (m *AllowlistServiceFactory) Validate() error { return m.Check() }

func (m *AllowlistServiceFactory) Build(_ context.Context, c modules.SchildCore) (modules.SchildService, error) {
	return internal.NewAllowlistService(m.AllowlistConfig, c, allowlistStates.Take(c, internal.NewAllowlistState)), nil
}

func (*AllowlistServiceFactory) CountConfigEntries(configPath string) (int, error) {
	var cfg config.AllowlistConfig
	if err := caddy_config.ModuleSettings(configPath, "allowlist", &cfg); err != nil {
		return 0, err
	}
	return len(cfg.Entries), cfg.Check()
}

var (
	_ modules.SchildServiceFactory  = (*AllowlistServiceFactory)(nil)
	_ caddy.Validator               = (*AllowlistServiceFactory)(nil)
	_ allowlist.CountsConfigEntries = (*AllowlistServiceFactory)(nil)
)

// Package caddymodule registers the allowlist with Caddy, as schild.allowlist.
package caddymodule

import (
	"context"

	"github.com/caddyserver/caddy/v2"
	"github.com/deutschland-schild/schild/gateway/internal/core/command_line"
	"github.com/deutschland-schild/schild/gateway/internal/core/config_file"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/core/state_pool"
	"github.com/deutschland-schild/schild/gateway/internal/feature/allowlist"
	"github.com/deutschland-schild/schild/gateway/internal/feature/allowlist/config"
	"github.com/deutschland-schild/schild/gateway/internal/feature/allowlist/impl"
)

func init() {
	caddy.RegisterModule(new(AllowlistServiceFactory))
	command_line.Register(impl.AllowCommand)
}

var allowlistStates = state_pool.New[*impl.AllowlistState]()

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

func (m *AllowlistServiceFactory) Build(ctx context.Context, c modules.SchildCore) (modules.SchildService, error) {
	isFirstConfig := false
	state, err := allowlistStates.TakeOrLoad(c, func() (*impl.AllowlistState, error) {
		isFirstConfig = true
		return impl.LoadAllowlistState(ctx, m.AllowlistConfig, c)
	})
	if err != nil {
		return nil, err
	}
	return impl.NewAllowlistService(m.AllowlistConfig, c, state, isFirstConfig), nil
}

func (*AllowlistServiceFactory) CountConfigEntries(configPath string) (int, error) {
	var cfg config.AllowlistConfig
	if err := config_file.ModuleSettings(configPath, "allowlist", &cfg); err != nil {
		return 0, err
	}
	return len(cfg.Entries), cfg.Check()
}

var (
	_ modules.SchildServiceFactory  = (*AllowlistServiceFactory)(nil)
	_ caddy.Validator               = (*AllowlistServiceFactory)(nil)
	_ allowlist.CountsConfigEntries = (*AllowlistServiceFactory)(nil)
)

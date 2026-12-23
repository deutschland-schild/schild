// Package caddymodule registers the module schild.waf with Caddy. A build that
// does not import it inspects no request with rules, and starts only when
// the Caddy config lists its modules and so leaves this one out.
package caddymodule

import (
	"context"

	"github.com/caddyserver/caddy/v2"

	"github.com/deutschland-schild/schild/gateway/internal/core/command_line"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/core/state_pool"
	"github.com/deutschland-schild/schild/gateway/internal/feature/waf"
	"github.com/deutschland-schild/schild/gateway/internal/feature/waf/config"
	"github.com/deutschland-schild/schild/gateway/internal/feature/waf/impl"
	"github.com/deutschland-schild/schild/gateway/internal/feature/waf/impl/registry"
)

func init() {
	caddy.RegisterModule(new(WAFServiceFactory))
	command_line.Register(impl.RulesCommand)
}

// wafStates has the rules of each running gateway. impl.WAFState says why they outlive
// a reload.
var wafStates = state_pool.New[*impl.WAFState]()

// WAFServiceFactory is the Caddy module schild.waf. Caddy makes one for every config and
// fills in its settings, and Build makes the WAFService that runs.
type WAFServiceFactory struct {
	// The settings: Caddy fills the fields from the JSON of the module, by their
	// json tags. An unknown key is refused.
	config.WAFConfig
}

// CaddyModule gives the module its name in the config, schild.waf.
func (*WAFServiceFactory) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{ID: "schild.waf", New: func() caddy.Module { return new(WAFServiceFactory) }}
}

func (m *WAFServiceFactory) Provision(caddy.Context) error {
	m.SetDefaults()
	return nil
}

func (m *WAFServiceFactory) Validate() error { return m.Check() }

// Build compiles the rules for the first config only. The next ones take them over as
// they are.
func (m *WAFServiceFactory) Build(ctx context.Context, c modules.SchildCore) (modules.SchildService, error) {
	settings := m.WAFConfig
	settings.OnlyDetects = c.Config().OnlyDetects()
	state, err := wafStates.TakeOrLoad(c, func() (*impl.WAFState, error) { return impl.LoadWAFState(ctx, settings, c) })
	if err != nil {
		return nil, err
	}
	s, err := impl.NewWAFService(settings, state)
	if err != nil {
		return nil, err // not s: a nil pointer is no nil interface
	}
	return s, nil
}

// CheckStoredSettings needs no settings of the config: which changes are valid does not
// depend on them.
func (*WAFServiceFactory) CheckStoredSettings(ctx context.Context, rows waf.StoredRows) error {
	return registry.CheckStoredSettings(ctx, rows)
}

var (
	_ modules.SchildServiceFactory = (*WAFServiceFactory)(nil)
	_ caddy.Provisioner            = (*WAFServiceFactory)(nil)
	_ caddy.Validator              = (*WAFServiceFactory)(nil)
	_ waf.ChecksStoredSettings     = (*WAFServiceFactory)(nil)
)

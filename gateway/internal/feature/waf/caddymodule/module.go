// Package caddymodule registers the module schild.waf with Caddy. A build that
// does not import it inspects no request with rules.
package caddymodule

import (
	"context"
	"time"

	"github.com/caddyserver/caddy/v2"

	"github.com/deutschland-schild/schild/gateway/internal/core/command_line"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/core/state_pool"
	"github.com/deutschland-schild/schild/gateway/internal/feature/preflight"
	"github.com/deutschland-schild/schild/gateway/internal/feature/waf"
	"github.com/deutschland-schild/schild/gateway/internal/feature/waf/config"
	"github.com/deutschland-schild/schild/gateway/internal/feature/waf/impl"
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

func (m *WAFServiceFactory) Build(_ context.Context, c modules.SchildCore) (modules.SchildService, error) {
	return impl.NewWAFService(m.WAFConfig, wafStates.Take(c, func() *impl.WAFState { return impl.NewWAFState(c) })), nil
}

// EvalTimeout is for a command that has no gateway to ask.
func (m *WAFServiceFactory) EvalTimeout() time.Duration {
	return time.Duration(m.EvalTimeoutMS) * time.Millisecond
}

// CheckCaddyConfig refuses states of the rule repositories that no website can have.
func (*WAFServiceFactory) CheckCaddyConfig(_, _ []byte, of modules.CaddyConfigFor) ([]string, error) {
	return nil, impl.CheckCaddyConfig(of)
}

func (*WAFServiceFactory) PreflightChecks() preflight.Checks { return impl.PreflightChecks() }

var (
	_ modules.SchildServiceFactory      = (*WAFServiceFactory)(nil)
	_ modules.ChecksCaddyConfig         = (*WAFServiceFactory)(nil)
	_ caddy.Provisioner                 = (*WAFServiceFactory)(nil)
	_ caddy.Validator                   = (*WAFServiceFactory)(nil)
	_ preflight.ProvidesPreflightChecks = (*WAFServiceFactory)(nil)
	_ waf.LimitsEvaluation              = (*WAFServiceFactory)(nil)
)

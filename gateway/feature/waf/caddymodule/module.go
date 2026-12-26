// Package caddymodule registers the module schild.waf with Caddy. A build that
// does not import it inspects no request with rules.
package caddymodule

import (
	"context"
	"time"

	"github.com/caddyserver/caddy/v2"

	"github.com/deutschland-schild/schild/gateway/core/command_line"
	"github.com/deutschland-schild/schild/gateway/core/modules"
	"github.com/deutschland-schild/schild/gateway/core/state_pool"
	"github.com/deutschland-schild/schild/gateway/feature/preflight"
	"github.com/deutschland-schild/schild/gateway/feature/storage/table_definitions"
	"github.com/deutschland-schild/schild/gateway/feature/waf"
	"github.com/deutschland-schild/schild/gateway/feature/waf/config"
	"github.com/deutschland-schild/schild/gateway/feature/waf/internal"
	"github.com/deutschland-schild/schild/gateway/feature/waf/internal/waf_tables"
)

func init() {
	caddy.RegisterModule(new(WAFServiceFactory))
	command_line.Register(internal.RulesCommand)
	table_definitions.Register(waf_tables.Tables())
}

// wafStates has the rules of each running gateway. internal.WAFState says why they outlive
// a reload.
var wafStates = state_pool.New[*internal.WAFState]()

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
	return internal.NewWAFService(m.WAFConfig, wafStates.Take(c, func() *internal.WAFState { return internal.NewWAFState(c) })), nil
}

// EvalTimeout is for a command that has no gateway to ask.
func (m *WAFServiceFactory) EvalTimeout() time.Duration {
	return time.Duration(m.EvalTimeoutMS) * time.Millisecond
}

// CheckCaddyConfig refuses states of the rule repositories that no website can have.
func (*WAFServiceFactory) CheckCaddyConfig(_, _ []byte, of modules.CaddyConfigFor) ([]string, error) {
	return nil, internal.CheckCaddyConfig(of)
}

func (*WAFServiceFactory) PreflightChecks() preflight.Checks { return internal.PreflightChecks() }

var (
	_ modules.SchildServiceFactory      = (*WAFServiceFactory)(nil)
	_ modules.ChecksCaddyConfig         = (*WAFServiceFactory)(nil)
	_ caddy.Provisioner                 = (*WAFServiceFactory)(nil)
	_ caddy.Validator                   = (*WAFServiceFactory)(nil)
	_ preflight.ProvidesPreflightChecks = (*WAFServiceFactory)(nil)
	_ waf.LimitsEvaluation              = (*WAFServiceFactory)(nil)
)

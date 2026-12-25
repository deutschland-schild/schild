// Package caddymodule registers the server check with Caddy, as schild.servercheck. A build
// that does not import it shows no servers and takes no reports of schild-agent.
package caddymodule

import (
	"context"
	"log/slog"
	"os"

	"github.com/caddyserver/caddy/v2"
	"github.com/deutschland-schild/schild/gateway/internal/core/command_line"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/core/state_pool"
	"github.com/deutschland-schild/schild/gateway/internal/feature/servercheck/config"
	"github.com/deutschland-schild/schild/gateway/internal/feature/servercheck/impl"
)

func init() {
	caddy.RegisterModule(new(ServerCheckServiceFactory))
	command_line.Register(impl.CheckCommand)
}

// serverCheckStates outlive a reload, so it gives no sender of the agent listener new limits.
var serverCheckStates = state_pool.New[*impl.ServerCheckState]()

// ServerCheckServiceFactory is the Caddy module schild.servercheck. Caddy makes one for every
// config and fills in its settings, and Build makes the ServerCheckService that runs.
type ServerCheckServiceFactory struct {
	// The settings: Caddy fills the fields from the JSON of the module, by their
	// json tags. An unknown key is refused.
	config.ServerCheckConfig

	log *slog.Logger
}

// CaddyModule gives the module its name in the config, schild.servercheck.
func (*ServerCheckServiceFactory) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{ID: "schild.servercheck", New: func() caddy.Module { return new(ServerCheckServiceFactory) }}
}

func (m *ServerCheckServiceFactory) Provision(ctx caddy.Context) error {
	m.log = ctx.Slogger()
	m.SetDefaults()
	return nil
}

// Validate runs for every config, at a start and at a reload, before anything of it runs.
// So no way of loading a config gets around the rules for agents.
func (m *ServerCheckServiceFactory) Validate() error {
	if err := m.Check(); err != nil {
		return err
	}
	if err := m.CheckAgentsAllowed(os.Getenv); err != nil {
		return err
	}
	if r := m.TestKeys(); !r.OK() {
		return r.Enforce(m.log) // nil in the test lab, with a warning
	}
	return nil
}

// CheckCaddyConfig warns about log files that Caddy does not rotate itself.
func (*ServerCheckServiceFactory) CheckCaddyConfig(next, running []byte, _ modules.CaddyConfigFor) ([]string, error) {
	return impl.CheckCaddyConfig(next, running), nil
}

func (m *ServerCheckServiceFactory) Build(_ context.Context, c modules.SchildCore) (modules.SchildService, error) {
	state := serverCheckStates.Take(c, func() *impl.ServerCheckState {
		return impl.NewServerCheckState(impl.DefaultLimits)
	})
	return impl.NewServerCheckService(m.ServerCheckConfig, c, state), nil
}

var (
	_ modules.SchildServiceFactory = (*ServerCheckServiceFactory)(nil)
	_ modules.ChecksCaddyConfig    = (*ServerCheckServiceFactory)(nil)
	_ caddy.Provisioner            = (*ServerCheckServiceFactory)(nil)
	_ caddy.Validator              = (*ServerCheckServiceFactory)(nil)
)

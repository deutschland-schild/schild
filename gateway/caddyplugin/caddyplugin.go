package caddyplugin

import (
	"errors"
	"fmt"
	"log/slog"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/modules/caddyevents"

	"github.com/deutschland-schild/schild/gateway/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/core"
	"github.com/deutschland-schild/schild/gateway/internal/core/caddy_config"
	"github.com/deutschland-schild/schild/gateway/internal/core/gateway_of_config"
	"github.com/deutschland-schild/schild/gateway/internal/core/gateway_settings"
)

func init() {
	caddy.RegisterModule(new(App))
}

// App is the Caddy app module schild (ctx.App("schild")): the settings of
// one Caddy config and its hold on the running state (state.go). It gives the
// http.handlers.schild handlers the gate.
//
// Provision only checks, so `caddy validate` opens no store; at a reload it
// takes hold of the gateway that runs. Start starts the gateway when none
// runs. A reload changes the running one once Caddy says that the whole config
// has started (loaded). Cleanup lets go of it.
type App struct {
	// The settings of the gateway itself. The global option schild of a Caddyfile sets them.
	gateway_settings.GatewaySettings
	// Caddyfile is the Caddyfile that gave the sites of the config. `--adapter schild` sets it.
	// Without it the operator wrote the sites for a Caddy of his own, and schild does not know
	// them.
	Caddyfile *caddy_config.Caddyfile `json:"caddyfile,omitempty"`
	// ModulesRaw are the settings of the modules of Schild. Every module of the build
	// runs, one that is not named here with its defaults.
	ModulesRaw caddy.ModuleMap `json:"modules,omitempty" caddy:"namespace=schild"`

	modules core.LoadedModules
	// atConfigEnd gives back what the modules took for this config. Cleanup runs it.
	atConfigEnd []func() error
	ctx         caddy.Context
	log         *slog.Logger
	dataDir     string
	st          *state // the running gateway, given back in Cleanup
	// change takes the settings over into a gateway that runs. nil: this
	// config starts it.
	change *core.ConfigChange
	// ownWebsites are the websites of the sites when Caddyfile is nil. Start reads them.
	ownWebsites *modules.WebsitesOfConfig
	// gateway is st for the handlers, the listeners and the storage.
	gateway gateway_of_config.Gateway
}

// CaddyModule gives the app its name in the config, schild.
func (*App) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{ID: "schild", New: func() caddy.Module { return new(App) }}
}

// Provision checks the config and starts nothing.
func (a *App) Provision(ctx caddy.Context) error {
	a.ctx, a.log = ctx, ctx.Slogger()
	a.gateway.Started = make(chan struct{})
	if err := a.loadModules(ctx); err != nil {
		return err
	}
	if caddy.Exiting() {
		return errors.New("schild: the process stops, it takes no new config")
	}
	events, err := ctx.App("events")
	if err != nil {
		return err
	}
	if err := events.(*caddyevents.App).On("started", loaded{a}); err != nil {
		return err
	}
	if err := events.(*caddyevents.App).On("stopping", stopping{a}); err != nil {
		return err
	}
	a.gateway.OwnSites = a.Caddyfile == nil
	if err := a.check(); err != nil {
		return fmt.Errorf("schild: %w", err)
	}
	return nil
}

// Acquire gives the handlers of the config their gateway. Caddy provisions them after this app.
func (a *App) Acquire() (*gateway_of_config.Gateway, error) { return &a.gateway, nil }

var (
	_ caddy.App                         = (*App)(nil)
	_ caddy.Provisioner                 = (*App)(nil)
	_ caddy.CleanerUpper                = (*App)(nil)
	_ gateway_of_config.GatewayProvider = (*App)(nil)
)

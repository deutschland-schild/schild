package caddyplugin

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/caddyserver/caddy/v2"

	"github.com/deutschland-schild/schild/contract/config"
	"github.com/deutschland-schild/schild/gateway/internal/core"
	"github.com/deutschland-schild/schild/gateway/internal/core/caddymodule"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
)

// Modules returns the modules of Schild this Caddy was built with, by the ID
// they have in Caddy.
func Modules() map[string]modules.SchildServiceFactory { return caddymodule.Modules() }

// loadModules has Caddy load the modules as guests of the app.
func (a *App) loadModules(ctx caddy.Context) error {
	if a.ModulesRaw == nil {
		a.ModulesRaw = caddy.ModuleMap{}
		for id := range Modules() {
			a.ModulesRaw[strings.TrimPrefix(id, "schild.")] = json.RawMessage("{}")
		}
	}
	loaded, err := ctx.LoadModule(a, "ModulesRaw")
	if err != nil {
		return fmt.Errorf("schild: %w", err)
	}
	a.modules = core.LoadedModules{
		Factories:   map[string]modules.SchildServiceFactory{},
		AtConfigEnd: func(f func() error) { a.atConfigEnd = append(a.atConfigEnd, f) },
	}
	for name, guest := range loaded.(map[string]any) {
		m, ok := guest.(modules.SchildServiceFactory)
		if !ok {
			return fmt.Errorf("schild: schild.%s is no module of Schild", name)
		}
		a.modules.Factories["schild."+name] = m
	}
	return nil
}

// checkModules refuses a schild.yaml that switches on a module that is not
// loaded.
func checkModules(cfg *config.Site, loaded map[string]modules.SchildServiceFactory) error {
	for _, need := range []struct {
		on              bool
		setting, module string
	}{
		{cfg.Export.OTLP.Enabled, "export.otlp.enabled", "schild.export"},
		{cfg.Export.NATS.Enabled, "export.nats.enabled", "schild.export"},
		{cfg.Bots.FCrDNSOn(), "bots.verify.fcrdns", "schild.bots"},
		{cfg.IntegrationAPI.Enabled, "integration_api.enabled", "schild.integrationapi"},
		{cfg.Monitoring.On(), "monitoring.enabled", "schild.monitoring"},
	} {
		if need.on && loaded[need.module] == nil {
			return fmt.Errorf("%s is true, and the module %s is not loaded: "+loadIt+", or set %s to false", need.setting, need.module, need.setting)
		}
	}
	if err := core.CheckClusterModule(cfg, loaded); err != nil {
		return err
	}
	if cfg.Geo.Downloads() && loaded["schild.geo"] == nil {
		return fmt.Errorf("geo.provider is %s, and the module schild.geo is not loaded: "+loadIt+", or set geo.provider to %s", cfg.Geo.Provider, config.GeoDBIP)
	}
	if cfg.HostCheck != nil && loaded["schild.servercheck"] == nil {
		return errors.New("host_check is set, and the module schild.servercheck is not loaded: " + loadIt + ", or take host_check out of schild.yaml")
	}
	if err := core.CheckRulesModule(cfg, loaded); err != nil {
		return err
	}
	if err := core.CheckBehaviourModule(cfg, loaded); err != nil {
		return err
	}
	return core.CheckDashboardModule(cfg, loaded)
}

const loadIt = core.LoadModule

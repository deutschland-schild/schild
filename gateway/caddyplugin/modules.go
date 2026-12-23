package caddyplugin

import (
	"fmt"
	"maps"

	"github.com/caddyserver/caddy/v2"

	"github.com/deutschland-schild/schild/gateway/internal/core"
	"github.com/deutschland-schild/schild/gateway/internal/core/caddymodule"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
)

// Modules returns the modules of Schild this Caddy was built with, by the ID
// they have in Caddy.
func Modules() map[string]modules.SchildServiceFactory { return caddymodule.Modules() }

// loadModules has Caddy load every module of the build as a guest of the app.
func (a *App) loadModules(ctx caddy.Context) error {
	a.ModulesRaw = caddymodule.WithAllModules(a.ModulesRaw)
	settings := maps.Clone(a.ModulesRaw) // LoadModule empties the field
	loaded, err := ctx.LoadModule(a, "ModulesRaw")
	if err != nil {
		return fmt.Errorf("schild: %w", err)
	}
	a.modules = core.LoadedModules{
		Factories:   map[string]modules.SchildServiceFactory{},
		Settings:    settings,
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

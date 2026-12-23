package caddymodule

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/caddyserver/caddy/v2"

	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
)

// Modules returns the modules of Schild this Caddy was built with, by the ID
// they have in Caddy. Each is a fresh value that no config uses yet.
func Modules() map[string]modules.SchildServiceFactory {
	found := map[string]modules.SchildServiceFactory{}
	for _, info := range caddy.GetModules("schild") {
		if m, ok := info.New().(modules.SchildServiceFactory); ok {
			found[string(info.ID)] = m
		}
	}
	return found
}

// ModulesWithDefaults returns them as Caddy makes them for a config that sets nothing.
func ModulesWithDefaults() (map[string]modules.SchildServiceFactory, error) {
	ctx, cancel := caddy.NewContext(caddy.Context{Context: context.Background()})
	defer cancel()
	made := Modules()
	for id := range made {
		m, err := ctx.LoadModuleByID(id, json.RawMessage("{}"))
		if err != nil {
			return nil, fmt.Errorf("%s: %w", id, err)
		}
		made[id] = m.(modules.SchildServiceFactory) // Modules has only these
	}
	return made, nil
}

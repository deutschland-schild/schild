package caddymodule

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"strings"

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

// WithAllModules adds the modules of the build that settings does not name, each with its
// defaults: every module of the build runs, and a config only has settings for them. The
// keys are names without "schild.". What the build lacks stays, and loading it fails.
func WithAllModules(settings map[string]json.RawMessage) map[string]json.RawMessage {
	all := map[string]json.RawMessage{}
	for id := range Modules() {
		all[strings.TrimPrefix(id, "schild.")] = json.RawMessage("{}")
	}
	maps.Copy(all, settings)
	return all
}

// LoadModule makes the module id from its JSON, as Caddy does for a config: with its defaults,
// and checked. It is for what has to know settings before Caddy runs the config, such as
// the adapter. Nothing is built or started.
func LoadModule(id string, settings json.RawMessage) (modules.SchildServiceFactory, error) {
	ctx, cancel := caddy.NewContext(caddy.Context{Context: context.Background()})
	defer cancel()
	loaded, err := ctx.LoadModuleByID(id, settings)
	if err != nil {
		return nil, err
	}
	m, ok := loaded.(modules.SchildServiceFactory)
	if !ok {
		return nil, fmt.Errorf("%s is no module of Schild", id)
	}
	return m, nil
}

// LoadModules is LoadModule for all modules of a config, by their name without "schild.".
// The result has their IDs.
func LoadModules(settings map[string]json.RawMessage) (map[string]modules.SchildServiceFactory, error) {
	loaded := make(map[string]modules.SchildServiceFactory, len(settings))
	for name, own := range settings {
		id := "schild." + name
		m, err := LoadModule(id, own)
		if err != nil {
			return nil, fmt.Errorf("apps.schild.modules.%s: %w", name, err)
		}
		loaded[id] = m
	}
	return loaded, nil
}

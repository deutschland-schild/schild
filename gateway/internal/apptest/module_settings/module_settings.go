// Package module_settings gives modules their settings as Caddy does, for tests of a
// gateway that runs without Caddy.
package module_settings

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/caddyserver/caddy/v2"

	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
)

// Fill fills in each factory from its JSON in settings, by its name there
// (apps.schild.modules), has it set its defaults and check the result. A module without
// JSON gets its defaults. It returns the JSON for core.LoadedModules.Settings.
func Fill(factories map[string]modules.SchildServiceFactory, settings map[string]string) (map[string]json.RawMessage, error) {
	ctx, cancel := caddy.NewContext(caddy.Context{Context: context.Background()})
	defer cancel()
	filled := map[string]json.RawMessage{}
	for id, m := range factories {
		name := strings.TrimPrefix(id, "schild.")
		filled[name] = json.RawMessage("{}")
		if raw := settings[name]; raw != "" {
			filled[name] = json.RawMessage(raw)
		}
		if err := caddy.StrictUnmarshalJSON(filled[name], m); err != nil {
			return nil, fmt.Errorf("%s: %w", id, err)
		}
		if p, ok := m.(caddy.Provisioner); ok {
			if err := p.Provision(ctx); err != nil {
				return nil, fmt.Errorf("%s: %w", id, err)
			}
		}
		if v, ok := m.(caddy.Validator); ok {
			if err := v.Validate(); err != nil {
				return nil, fmt.Errorf("%s: %w", id, err)
			}
		}
	}
	return filled, nil
}

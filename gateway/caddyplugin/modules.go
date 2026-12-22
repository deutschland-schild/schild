package caddyplugin

import (
	"fmt"

	"github.com/caddyserver/caddy/v2"

	"github.com/deutschland-schild/schild/contract/config"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
)

// Modules returns the modules of Schild this Caddy was built with, by the ID
// they have in Caddy.
func Modules() map[string]modules.Module {
	found := map[string]modules.Module{}
	for _, info := range caddy.GetModules("schild") {
		if m, ok := info.New().(modules.Module); ok {
			found[string(info.ID)] = m
		}
	}
	return found
}

// checkModules refuses a schild.yaml that switches on a module this Caddy was
// built without.
func checkModules(cfg *config.Site) error {
	built := Modules()
	for _, need := range []struct {
		on              bool
		setting, module string
	}{
		{cfg.IntegrationAPI.Enabled, "integration_api.enabled", "schild.integrationapi"},
	} {
		if need.on && built[need.module] == nil {
			return fmt.Errorf("%s is true, and this Caddy was built without the module %s: build it with github.com/deutschland-schild/schild/gateway/caddyplugin/standard, or set %s to false", need.setting, need.module, need.setting)
		}
	}
	return nil
}

package start_checks

import (
	"github.com/deutschland-schild/schild/contract/config"
	"github.com/deutschland-schild/schild/gateway/internal/core/caddy_config"
	"github.com/deutschland-schild/schild/gateway/internal/core/caddymodule"
	"github.com/deutschland-schild/schild/gateway/internal/core/config_file"
)

// checkModules has Caddy load each module of the config at path from its JSON, as a start
// does. The module refuses what no gateway may run with, such as a test key of an agent.
// Then no two listeners may have the same address. Nothing is started.
func checkModules(path string, cfg *config.Site) error {
	settings, err := config_file.ModulesJSON(path)
	if err != nil {
		return err
	}
	loaded, err := caddymodule.LoadModules(caddymodule.WithAllModules(settings))
	if err != nil {
		return err
	}
	return caddy_config.CheckModuleListeners(cfg, loaded)
}

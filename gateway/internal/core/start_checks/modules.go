package start_checks

import (
	"github.com/deutschland-schild/schild/contract/config"
	"github.com/deutschland-schild/schild/gateway/internal/core/caddy_config"
	"github.com/deutschland-schild/schild/gateway/internal/core/caddymodule"
	"github.com/deutschland-schild/schild/gateway/internal/core/config_file"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
)

// checkModules has Caddy load each module of the config at path from its JSON, as a start
// does. The module refuses what no gateway may run with, such as a test key of an agent.
// Then no two listeners may have the same address. Nothing is started.
func checkModules(path string, cfg *config.Site) (map[string]modules.SchildServiceFactory, error) {
	loaded, err := loadModules(path)
	if err != nil {
		return nil, err
	}
	return loaded, caddy_config.CheckModuleListeners(cfg, loaded)
}

// loadModules are the modules of the build with the settings they have in the config at
// path, by their ID.
func loadModules(path string) (map[string]modules.SchildServiceFactory, error) {
	settings, err := config_file.ModulesJSON(path)
	if err != nil {
		return nil, err
	}
	return caddymodule.LoadModules(caddymodule.WithAllModules(settings))
}

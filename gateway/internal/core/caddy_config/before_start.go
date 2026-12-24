package caddy_config

import (
	"fmt"
	"io"

	"github.com/deutschland-schild/schild/contract/config"
	"github.com/deutschland-schild/schild/gateway/internal/core/caddymodule"
	"github.com/deutschland-schild/schild/gateway/internal/core/config_file"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
)

// What `schild run` and `schild preflight` check of a config before Caddy starts.

// CheckModules has Caddy load each module of the config at path from its JSON, as a start
// does. The module refuses what no gateway may run with, such as a test key of an agent.
// Then no two listeners may have the same address. Nothing is started.
func CheckModules(path string, cfg *config.Site) (map[string]modules.SchildServiceFactory, error) {
	loaded, err := LoadModules(path)
	if err != nil {
		return nil, err
	}
	return loaded, CheckModuleListeners(cfg, loaded)
}

// LoadModules are the modules of the build with the settings they have in the config at
// path, by their ID.
func LoadModules(path string) (map[string]modules.SchildServiceFactory, error) {
	settings, err := config_file.ModulesJSON(path)
	if err != nil {
		return nil, err
	}
	return caddymodule.LoadModules(caddymodule.WithAllModules(settings))
}

// CheckCaddyfileBeforeStart checks the Caddyfile of ingress mode (ADR-0014): it exists,
// adapts with the stock adapter, and every site that reaches a backend uses the schild
// directive. out gets the result. loaded are the modules of the config.
func CheckCaddyfileBeforeStart(out io.Writer, cfg *config.Site, dataDir string, loaded map[string]modules.SchildServiceFactory) error {
	if !cfg.CaddyIngress() {
		return nil
	}
	ing, note, err := CheckCaddyfileForCommand(cfg, dataDir, loaded)
	if note != "" {
		fmt.Fprintf(out, "  NOTE      %s\n", note)
	}
	PrintCaddyfileCheck(out, cfg, ing, err)
	if err != nil {
		return fmt.Errorf("ingress: %w", err)
	}
	return nil
}

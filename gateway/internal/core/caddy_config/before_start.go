package caddy_config

import (
	"fmt"
	"io"
	"os"

	"github.com/deutschland-schild/schild/gateway/internal/core/caddymodule"
	"github.com/deutschland-schild/schild/gateway/internal/core/gateway_settings"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
)

// What `schild run` and `schild preflight` check of a config before Caddy starts.

// CheckModules has Caddy load each module of the config at path from its JSON, as a start
// does. The module refuses what no gateway may run with, such as a test key of an agent.
// Then no two listeners may have the same address. Nothing is started.
func CheckModules(path string, settings gateway_settings.GatewaySettings) (map[string]modules.SchildServiceFactory, error) {
	loaded, err := LoadModules(path)
	if err != nil {
		return nil, err
	}
	return loaded, CheckModuleListeners(settings, loaded)
}

// LoadModules are the modules of the build with the settings they have in the config at
// path, by their ID.
func LoadModules(path string) (map[string]modules.SchildServiceFactory, error) {
	app, err := schildAppOf(gateway_settings.ConfigPath(path, os.Getenv))
	if err != nil {
		return nil, err
	}
	return caddymodule.LoadModules(caddymodule.WithAllModules(app.Modules))
}

// CheckCaddyfileBeforeStart checks the Caddyfile at caddyfile (ADR-0014; "": the config is a
// JSON of Caddy, whose sites schild does not know): it exists, adapts with the stock adapter, and every site that reaches a backend uses the schild
// directive. out gets the result. loaded are the modules of the config.
func CheckCaddyfileBeforeStart(out io.Writer, caddyfile, dataDir string, loaded map[string]modules.SchildServiceFactory) error {
	if caddyfile == "" {
		return nil
	}
	ing, note, err := CheckCaddyfileForCommand(caddyfile, dataDir, loaded)
	if note != "" {
		fmt.Fprintf(out, "  NOTE      %s\n", note)
	}
	PrintCaddyfileCheck(out, caddyfile, ing, err)
	if err != nil {
		return fmt.Errorf("ingress: %w", err)
	}
	return nil
}

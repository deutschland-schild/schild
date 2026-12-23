package start_checks

import (
	"context"
	"fmt"
	"maps"
	"slices"

	"github.com/caddyserver/caddy/v2"

	"github.com/deutschland-schild/schild/gateway/internal/core/config_file"
)

// checkModules has Caddy load each module of the config at path from its JSON, as a start
// does. The module refuses what no gateway may run with, such as a test key of an agent. A
// module that is only checked starts nothing.
func checkModules(path string) error {
	settings, err := config_file.ModulesJSON(path)
	if err != nil {
		return err
	}
	ctx, cancel := caddy.NewContext(caddy.Context{Context: context.Background()})
	defer cancel()
	for _, name := range slices.Sorted(maps.Keys(settings)) {
		if _, err := ctx.LoadModuleByID("schild."+name, settings[name]); err != nil {
			return fmt.Errorf("apps.schild.modules.%s: %w", name, err)
		}
	}
	return nil
}

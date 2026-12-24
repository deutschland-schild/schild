package caddy_config

import (
	"fmt"
	"maps"
	"slices"

	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
)

// changeByModules lets every module change its part of next. The order is always the same,
// because the config is made twice and has to come out the same (Caddyfile.Digest).
func changeByModules(loaded map[string]modules.SchildServiceFactory, next map[string]any) error {
	for _, id := range slices.Sorted(maps.Keys(loaded)) {
		m, ok := loaded[id].(modules.ChangesCaddyConfig)
		if !ok {
			continue
		}
		if err := m.ChangeCaddyConfig(next); err != nil {
			return fmt.Errorf("module %s: %w", id, err)
		}
	}
	return nil
}

// checkByModules lets every module check next, which all of them have changed before.
// refused has the error of each module that refuses it, so that one look shows all.
func checkByModules(loaded map[string]modules.SchildServiceFactory, next, running []byte) (warnings []string, refused []error) {
	for _, id := range slices.Sorted(maps.Keys(loaded)) {
		m, ok := loaded[id].(modules.ChecksCaddyConfig)
		if !ok {
			continue
		}
		said, err := m.CheckCaddyConfig(next, running)
		warnings = append(warnings, said...)
		if err != nil {
			refused = append(refused, fmt.Errorf("module %s: %w", id, err))
		}
	}
	return warnings, refused
}

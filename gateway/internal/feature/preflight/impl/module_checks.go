package impl

import (
	"maps"
	"slices"

	"github.com/deutschland-schild/schild/gateway/internal/core/caddymodule"
	"github.com/deutschland-schild/schild/gateway/internal/feature/preflight"
)

// checksOfModules are those of the modules of this build, by the ID of the module.
func checksOfModules() (checks []preflight.Checks) {
	build := caddymodule.Modules()
	for _, id := range slices.Sorted(maps.Keys(build)) {
		if m, ok := build[id].(preflight.ProvidesPreflightChecks); ok {
			checks = append(checks, m.PreflightChecks())
		}
	}
	return checks
}

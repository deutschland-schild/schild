package preflight

import (
	"maps"
	"slices"

	preflight_contract "github.com/deutschland-schild/schild/gateway/feature/preflight"
	"github.com/deutschland-schild/schild/gateway/internal/core/caddymodule"
)

// checksOfModules are those of the modules of this build, by the ID of the module.
func checksOfModules() (checks []preflight_contract.Checks) {
	build := caddymodule.Modules()
	for _, id := range slices.Sorted(maps.Keys(build)) {
		if m, ok := build[id].(preflight_contract.ProvidesPreflightChecks); ok {
			checks = append(checks, m.PreflightChecks())
		}
	}
	return checks
}

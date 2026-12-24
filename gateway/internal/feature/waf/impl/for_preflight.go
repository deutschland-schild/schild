package impl

import (
	"context"

	"github.com/deutschland-schild/schild/gateway/internal/feature/preflight"
	"github.com/deutschland-schild/schild/gateway/internal/feature/waf/impl/registry"
)

// PreflightChecks are the settings of the rules people changed. Which are valid does not
// depend on the config. The factory hands them out, because no service exists before a start.
func PreflightChecks() preflight.Checks {
	return preflight.Checks{StoredSettings: func(ctx context.Context, _ string, rows preflight.StoredRows) []string {
		if err := registry.CheckStoredSettings(ctx, rows); err != nil {
			return []string{err.Error()}
		}
		return nil
	}}
}

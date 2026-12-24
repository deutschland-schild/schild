package for_preflight

import (
	"context"

	"github.com/deutschland-schild/schild/gateway/internal/feature/preflight"
	"github.com/deutschland-schild/schild/gateway/internal/feature/waf"
)

// Checks are the settings of the rules people changed. Which are valid does not depend on the
// config.
func Checks(module waf.ChecksStoredSettings) preflight.Checks {
	return preflight.Checks{StoredSettings: func(ctx context.Context, _ string, rows preflight.StoredRows) []string {
		if err := module.CheckStoredSettings(ctx, rows); err != nil {
			return []string{err.Error()}
		}
		return nil
	}}
}

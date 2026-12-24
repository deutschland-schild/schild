package for_preflight

import (
	"context"

	"github.com/deutschland-schild/schild/gateway/internal/core/config_file"
	"github.com/deutschland-schild/schild/gateway/internal/feature/behaviour"
	"github.com/deutschland-schild/schild/gateway/internal/feature/preflight"
)

// Checks are the behaviour settings and rate limits people changed: whether they still fit
// the config. module is filled with its settings there.
func Checks(module behaviour.ReadsStoredSettings) preflight.Checks {
	return preflight.Checks{StoredSettings: func(ctx context.Context, configPath string, rows preflight.StoredRows) []string {
		if err := config_file.ModuleSettings(configPath, "behaviour", module); err != nil {
			return []string{err.Error()}
		}
		return module.DroppedSettings(ctx, rows)
	}}
}

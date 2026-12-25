package impl

import (
	"context"
	"fmt"

	"github.com/deutschland-schild/schild/gateway/internal/core/caddy_config"
	"github.com/deutschland-schild/schild/gateway/internal/feature/behaviour"
	"github.com/deutschland-schild/schild/gateway/internal/feature/behaviour/config"
	"github.com/deutschland-schild/schild/gateway/internal/feature/preflight"
)

// PreflightChecks are the behaviour settings and rate limits people changed: whether they
// still fit the config. The factory hands them out, because no service exists before a start.
// settings are its own, and filled from the config there.
func PreflightChecks(settings *config.BehaviourConfig) preflight.Checks {
	return preflight.Checks{StoredSettings: func(ctx context.Context, configPath string, rows preflight.StoredRows) []string {
		if err := caddy_config.ModuleSettings(configPath, "behaviour", settings); err != nil {
			return []string{err.Error()}
		}
		return droppedSettings(ctx, rows, *settings)
	}}
}

// droppedSettings says what a start with the config base would not apply of the changes
// stored in st, one line for each. It changes nothing.
func droppedSettings(ctx context.Context, st behaviour.StoredValues, base config.BehaviourConfig) (dropped []string) {
	s := readStoredSettings(ctx, st, base)
	if s.limitsErr != nil {
		dropped = append(dropped, fmt.Sprintf("%s (%v)", droppedLimitsMsg, s.limitsErr))
	}
	if s.changeErr != nil {
		dropped = append(dropped, fmt.Sprintf("%s (%v)", droppedChangeMsg, s.changeErr))
	}
	return dropped
}

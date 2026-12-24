package preflight

import (
	"context"
	"maps"
	"slices"

	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
)

// DroppedSettings says, without a running gateway, what a start with the config at
// configPath would not apply of the settings stored by the dashboard: one text for each, with
// the reason, by the ID of the module. build are the modules of this build
// (caddymodule.Modules).
//
// The config wins then, and the gateway starts (FEAT-12). That must not happen silently, so
// the commands say it until the settings are saved again, as the start log and the dashboard
// do.
func DroppedSettings(ctx context.Context, rows StoredRows, build map[string]modules.SchildServiceFactory, configPath string) (dropped []string) {
	checks := map[string]func() []string{}
	for id, m := range build {
		if m, ok := m.(ProvidesPreflightChecks); ok {
			if check := m.PreflightChecks().StoredSettings; check != nil {
				checks[id] = func() []string { return check(ctx, configPath, rows) }
			}
		}
	}
	for _, id := range slices.Sorted(maps.Keys(checks)) {
		dropped = append(dropped, checks[id]()...)
	}
	return dropped
}

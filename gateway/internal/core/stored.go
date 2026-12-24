package core

import (
	"context"
	"encoding/json"

	"github.com/deutschland-schild/schild/contract/config"
	"github.com/deutschland-schild/schild/gateway/internal/core/caddymodule"
	"github.com/deutschland-schild/schild/gateway/internal/feature/storage/retention"
	"github.com/deutschland-schild/schild/gateway/internal/feature/storage/store"
	"github.com/deutschland-schild/schild/gateway/internal/feature/waf"
)

// Settings stored by the dashboard that no longer fit are not applied at start: the config
// wins and the gateway starts (FEAT-12). That must not happen silently, so the start log,
// `schild status`, `schild preflight` and the dashboard (baseline reason
// dashboard_settings_dropped) say it until the settings are saved again.

// siteOf validates the config of the file. What people changed of the retention is not in
// it (retention.RuntimeConfigStore).
func siteOf(base map[string]any) (*config.Site, error) {
	b, err := json.Marshal(base)
	if err != nil {
		return nil, err
	}
	return config.ParseSiteJSON(b)
}

// DroppedSettings checks, without a running gateway, what New would not
// apply of the settings stored by the dashboard: one line per finding, with
// the validation error. path is the config file. The rate limits come first, then the
// retention and the rules.
func DroppedSettings(ctx context.Context, st *store.Store, path string) []string {
	out, err := droppedOfBehaviour(ctx, st, path)
	if err != nil {
		out = append(out, err.Error())
	}
	if err := retention.CheckStored(ctx, st); err != nil {
		out = append(out, err.Error())
	}
	for _, m := range caddymodule.Modules() {
		if m, ok := m.(waf.ChecksStoredSettings); ok {
			if err := m.CheckStoredSettings(ctx, st); err != nil {
				out = append(out, err.Error())
			}
		}
	}
	return out
}

// SettingsDropped reports whether settings stored by the dashboard were not applied at start and have not been saved again since.
func (gw *Gateway) SettingsDropped() bool {
	r := gw.rules()
	return gw.retentionRuntime.NotApplied() || r != nil && r.SettingsDropped()
}

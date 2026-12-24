package core

import (
	"encoding/json"

	"github.com/deutschland-schild/schild/contract/config"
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

// SettingsDropped reports whether settings stored by the dashboard were not applied at start and have not been saved again since.
func (gw *Gateway) SettingsDropped() bool {
	r := gw.rules()
	return gw.retentionRuntime.NotApplied() || r != nil && r.SettingsDropped()
}

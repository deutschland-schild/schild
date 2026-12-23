package core

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/deutschland-schild/schild/contract/config"
	"github.com/deutschland-schild/schild/gateway/internal/core/caddymodule"
	"github.com/deutschland-schild/schild/gateway/internal/core/storage/retention"
	"github.com/deutschland-schild/schild/gateway/internal/core/store"
	"github.com/deutschland-schild/schild/gateway/internal/feature/waf"
)

// Settings stored by the dashboard that no longer fit schild.yaml are not
// applied at start: the file wins and the gateway starts (FEAT-12). That must
// not happen silently, so the start log, `schild status`, `schild preflight`
// and the dashboard (baseline reason dashboard_settings_dropped) say it
// until the settings are saved again or schild.yaml fits again.
const (
	droppedOverlayMsg = "settings saved in the dashboard no longer fit schild.yaml and are NOT applied: schild.yaml counts. " +
		"Check the settings in the dashboard and save them again, or correct schild.yaml and restart"
)

// mergeConfig merges the settings overlay into the config of the file and
// validates the result like schild.yaml. What people changed of the retention is not in it
// (retention.RuntimeConfigStore).
func mergeConfig(base, ov map[string]any) (*config.Site, error) {
	// ADR-0004: a mode the dashboard saved before means nothing any more.
	ov = cloneMap(ov)
	delete(ov, "mode")
	// Left by an older version: retention.StoreKey and the modules schild.behaviour and
	// schild.waf took these parts over.
	delete(ov, "retention")
	delete(ov, "behaviour")
	delete(ov, "rules")
	b, err := json.Marshal(deepMerge(base, ov))
	if err != nil {
		return nil, err
	}
	return config.ParseSiteJSON(b)
}

// DroppedSettings checks, without a running gateway, what New would not
// apply of the settings stored by the dashboard: one line per finding, with
// the validation error. base is the config of the file at path (LoadConfig). The
// rate limits come first, then the overlay, the retention and the rules.
func DroppedSettings(ctx context.Context, st *store.Store, base map[string]any, path string) []string {
	out, err := droppedOfBehaviour(ctx, st, path)
	if err != nil {
		out = append(out, err.Error())
	}
	if raw, err := st.Get(ctx, overlayKey); err == nil {
		var ov map[string]any
		if json.Unmarshal(raw, &ov) == nil {
			if _, err := mergeConfig(base, ov); err != nil {
				out = append(out, fmt.Sprintf("%s (%v)", droppedOverlayMsg, err))
			}
		}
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

// SettingsDropped reports whether settings of schild.yaml stored by the dashboard were not
// applied at start and have not been saved again since.
func (gw *Gateway) SettingsDropped() bool {
	r := gw.rules()
	return gw.droppedOverlay.Load() || gw.retentionRuntime.NotApplied() || r != nil && r.SettingsDropped()
}

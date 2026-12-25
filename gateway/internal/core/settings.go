package core

import (
	"context"
	"encoding/json"
	"os"

	"github.com/deutschland-schild/schild/contract/config"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
)

// tellSettings hands the settings to the modules of set that prepare them.
// Called with gw.mu held, or before anything else runs.
func (gw *Gateway) tellSettings(ctx context.Context, set *moduleSet, c *config.Site) {
	if len(set.usesSettings) == 0 {
		return
	}
	s := modules.Settings{Site: c}
	for _, m := range set.usesSettings {
		m.UseSettings(ctx, s)
	}
}

// siteOf validates the config of the file. What people changed is not in it
// (moduleSet.changeSettings).
func siteOf(base map[string]any) (*config.Site, error) {
	b, err := json.Marshal(base)
	if err != nil {
		return nil, err
	}
	return config.ParseSiteJSON(b)
}

// schildYAML is SchildCore.SchildYAML.
func (gw *Gateway) schildYAML() []byte { return *gw.loadedYAML.Load() }

// readSchildYAML keeps the text of the schild.yaml that was just loaded. A file that is gone
// meanwhile reads as an empty one: the settings are in force all the same.
func (gw *Gateway) readSchildYAML() {
	text, _ := os.ReadFile(gw.opts.ConfigPath)
	gw.loadedYAML.Store(&text)
}

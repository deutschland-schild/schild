package core

import (
	"context"

	"github.com/deutschland-schild/schild/contract/config"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
)

// tellSettings hands the settings to the modules of set that prepare them.
// Called with a.mu held, or before anything else runs.
func (gw *Gateway) tellSettings(ctx context.Context, set *moduleSet, c *config.Site) {
	if len(set.usesSettings) == 0 {
		return
	}
	s := modules.Settings{Site: c}
	for _, m := range set.usesSettings {
		m.UseSettings(ctx, s)
	}
}

package core

import (
	"context"
	"time"

	"github.com/deutschland-schild/schild/gateway/internal/core/caddy_config"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
)

// recordWait is the time the note about a config has after a reload that took long.
const recordWait = 30 * time.Second

// recordAppliedConfig tells the module that notes it which config a start or a reload brought.
// n is nil when schild does not know the sites. The config is in force all the same when that
// fails (contracts/audit.md section 11).
func (gw *Gateway) recordAppliedConfig(ctx context.Context, n *caddy_config.CheckedCaddyfile) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), recordWait)
	defer cancel()
	set := gw.modules.Load()
	var sites []byte
	if n != nil {
		sites = n.Ingress.JSON
	}
	content, err := gw.settingsOf(set).With(sites)
	if err == nil {
		err = set.recordsAppliedConfig.RecordAppliedConfig(ctx, modules.AppliedConfig{Content: content})
	}
	if err != nil {
		gw.log.Error("the applied configuration is not recorded", "err", err)
	}
}

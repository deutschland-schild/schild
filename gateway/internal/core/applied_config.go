package core

import (
	"context"
	"encoding/json"
	"time"

	"github.com/deutschland-schild/schild/gateway/internal/core/caddy_config"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
)

// recordWait is the time the note about a config has after a reload that took long.
const recordWait = 30 * time.Second

// recordSchildYAML notes the schild.yaml of a start or a reload, with the defaults filled in.
func (gw *Gateway) recordSchildYAML(ctx context.Context) {
	content, err := json.Marshal(gw.base)
	if err != nil {
		gw.log.Error("the applied configuration is not recorded", "source", modules.FromSchildYAML, "err", err)
		return
	}
	gw.recordAppliedConfig(ctx, modules.AppliedConfig{Source: modules.FromSchildYAML, Content: content})
}

// recordCaddyfile notes the Caddyfile of a start or a reload.
func (gw *Gateway) recordCaddyfile(ctx context.Context, n *caddy_config.CheckedCaddyfile) {
	gw.recordAppliedConfig(ctx, modules.AppliedConfig{Source: modules.FromCaddyfile, Content: n.Ingress.JSON})
}

// recordAppliedConfig tells the module that notes it. The config is in force all the same when
// that fails (contracts/audit.md section 11).
func (gw *Gateway) recordAppliedConfig(ctx context.Context, applied modules.AppliedConfig) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), recordWait)
	defer cancel()
	if err := gw.modules.Load().recordsAppliedConfig.RecordAppliedConfig(ctx, applied); err != nil {
		gw.log.Error("the applied configuration is not recorded", "source", applied.Source, "err", err)
	}
}

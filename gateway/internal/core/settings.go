package core

import (
	"context"

	"github.com/deutschland-schild/schild/contract/config"
)

// updateSettings is SchildCore.UpdateSettings.
func (gw *Gateway) updateSettings(ctx context.Context, update func(file *config.Site) error) error {
	gw.mu.Lock()
	defer gw.mu.Unlock()
	next, err := siteOf(gw.base)
	if err != nil {
		return err
	}
	if err := update(next); err != nil {
		return err
	}
	gw.modules.Load().changeSettings(next)
	gw.cfg.Store(next)
	gw.useSite(ctx, next)
	return nil
}

// changeSettings puts what people changed on top of site, which has the values of the config
// file. The caller holds gw.mu, or nothing else runs yet.
func (set *moduleSet) changeSettings(site *config.Site) {
	for _, m := range set.changesSettings {
		m.ChangeSettings(site)
	}
}

func (gw *Gateway) useSite(ctx context.Context, next *config.Site) {
	gw.tellSettings(ctx, gw.modules.Load(), next)
	if err := gw.applyComponents(ctx, next); err != nil {
		gw.log.Warn("apply component config", "err", err)
	}
}

package core

import (
	"context"
	"time"

	"github.com/deutschland-schild/schild/contract/config"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/feature/storage/retention"
)

// Apply validates and applies a settings patch from the dashboard.
func (gw *Gateway) Apply(ctx context.Context, p modules.SettingsPatch) (*config.Site, error) {
	gw.mu.Lock()
	defer gw.mu.Unlock()
	if p.Retention == nil {
		return gw.Config(), nil
	}
	next, err := gw.changeRetention(ctx, func(file retention.RetentionConfig) error {
		return gw.retentionRuntime.Change(ctx, gw.Audit, file, *p.Retention)
	})
	if err != nil {
		return nil, err
	}
	gw.log.Info("settings changed in the dashboard")
	return next, nil
}

// takeRetention takes over what another gateway of the group changed.
func (gw *Gateway) takeRetention(ctx context.Context, old, value []byte) error {
	gw.mu.Lock()
	defer gw.mu.Unlock()
	_, err := gw.changeRetention(ctx, func(retention.RetentionConfig) error {
		return gw.retentionRuntime.TakeFromGroup(ctx, old, value)
	})
	return err
}

// changeRetention runs change, which gets the values of the config file, and puts its
// result in force. The caller holds gw.mu.
func (gw *Gateway) changeRetention(ctx context.Context, change func(file retention.RetentionConfig) error) (*config.Site, error) {
	site, err := siteOf(gw.base)
	if err != nil {
		return nil, err
	}
	if err := change(retention.RetentionConfig(site.Retention)); err != nil {
		return nil, err
	}
	prev := gw.Config()
	next := *prev
	next.Retention = site.Retention
	gw.useRuntimeRetention(&next)
	gw.cfg.Store(&next)
	gw.applyRuntime(ctx, prev, &next)
	return &next, nil
}

// useRuntimeRetention puts what people changed of the retention on top of site, which
// has the values of the config file. The caller holds gw.mu.
func (gw *Gateway) useRuntimeRetention(site *config.Site) {
	site.Retention = config.Retention(gw.retentionRuntime.EffectiveConfig(retention.RetentionConfig(site.Retention)))
}

func (gw *Gateway) applyRuntime(ctx context.Context, prev, next *config.Site) {
	gw.useSite(ctx, next)
	gw.logConfigChange(ctx, time.Now().UTC(), prev.Mode, next)
}

func (gw *Gateway) useSite(ctx context.Context, next *config.Site) {
	gw.tellSettings(ctx, gw.modules.Load(), next)
	if err := gw.applyComponents(ctx, next); err != nil {
		gw.log.Warn("apply component config", "err", err)
	}
}

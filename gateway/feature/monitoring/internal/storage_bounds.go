package internal

import (
	"time"

	cm "github.com/deutschland-schild/schild/contract/monitoring"
	"github.com/deutschland-schild/schild/gateway/feature/monitoring"
	"github.com/deutschland-schild/schild/gateway/feature/monitoring/config"
	"github.com/deutschland-schild/schild/gateway/internal/lib/duration_settings"
	"github.com/deutschland-schild/schild/gateway/internal/lib/size_settings"
)

// StorageBoundsOf is what a monitoring with these settings may store.
func StorageBoundsOf(cfg config.MonitoringConfig) monitoring.StorageBounds {
	b := monitoring.StorageBounds{MaxTrackedWebsites: cfg.Websites.MaxTracked, WebsiteTopK: websiteTopK(cfg.Websites),
		TopListsActiveCap: cfg.Websites.TopListsActiveCap, MetricsMaxSizeMB: size_settings.InMiB(cfg.Websites.MaxSize)}
	if cfg.On() {
		b.Rings = ringsOf(cfg.Keep)
	}
	if cfg.RequestsOn() {
		b.RequestsMaxSizeMB = size_settings.InMiB(cfg.Requests.MaxSize)
	}
	return b
}

// ringsOf are the rings of metrics.db, the default ones when keep is not set.
func ringsOf(keep config.KeepConfig) []cm.Ring {
	if keep.TenSeconds == 0 {
		keep = config.KeepConfig{TenSeconds: config.DefaultKeepTenSeconds, Minute: config.DefaultKeepMinute, TenMinutes: config.DefaultKeepTenMinutes}
	}
	return cm.Rings(duration_settings.In(keep.TenSeconds, time.Hour), duration_settings.In(keep.Minute, time.Hour), duration_settings.In(keep.TenMinutes, duration_settings.Day))
}

// websiteTopK is how many entries the top lists of a website have, 0 for no lists.
func websiteTopK(cfg config.WebsitesConfig) int {
	switch cfg.TopLists {
	case config.TopListsOff:
		return 0
	case config.TopListsSmall:
		return 4
	}
	return cm.SiteTopK
}

package impl

import (
	cm "github.com/deutschland-schild/schild/contract/monitoring"
	"github.com/deutschland-schild/schild/gateway/internal/feature/monitoring"
	"github.com/deutschland-schild/schild/gateway/internal/feature/monitoring/config"
)

// StorageBoundsOf is what a monitoring with these settings may store.
func StorageBoundsOf(cfg config.MonitoringConfig) monitoring.StorageBounds {
	b := monitoring.StorageBounds{MaxTrackedWebsites: cfg.Websites.MaxTracked, WebsiteTopK: websiteTopK(cfg.Websites),
		TopListsActiveCap: cfg.Websites.TopListsActiveCap, MetricsMaxSizeMB: cfg.Websites.MaxSizeMB}
	if cfg.On() {
		b.Rings = ringsOf(cfg.Keep)
	}
	if cfg.RequestsOn() {
		b.RequestsMaxSizeMB = cfg.Requests.MaxSizeMB
	}
	return b
}

// ringsOf are the rings of metrics.db, the default ones when keep is not set.
func ringsOf(keep config.KeepConfig) []cm.Ring {
	if keep.TenSecondsHours == 0 {
		keep = config.KeepConfig{TenSecondsHours: config.DefaultKeepTenSecondsHours, MinuteHours: config.DefaultKeepMinuteHours, TenMinuteDays: config.DefaultKeepTenMinuteDays}
	}
	return cm.Rings(keep.TenSecondsHours, keep.MinuteHours, keep.TenMinuteDays)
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

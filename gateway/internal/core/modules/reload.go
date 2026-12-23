package modules

import (
	"context"
	"encoding/json"
	"time"

	"github.com/deutschland-schild/schild/contract/config"
)

// What a reload and the modules know of each other.

// LocksWebsites is a module that keeps visitors out of websites. While a
// website is locked, a reload that changes how it is served is refused: it
// could open the website.
type LocksWebsites interface {
	// LockedWebsites are the ids of the websites that are locked now.
	LockedWebsites() []string
	// HoldLocks keeps every change of the locks waiting until release is
	// called. A reload holds them, so none is set for a website it takes away.
	HoldLocks() (release func())
}

// HasWebsiteSettings is a module with settings that follow the name of a website.
type HasWebsiteSettings interface {
	// HasSettings reports whether the website has any.
	HasSettings(website string) bool
}

// TakesSettings is a module that prepares the settings instead of reading
// SchildCore.Config at each use.
type TakesSettings interface {
	// UseSettings is called with the settings of the config before the module
	// gets its first request, and after each change in the dashboard. All
	// modules of the config are there to be found by then.
	UseSettings(ctx context.Context, s Settings)
}

// Settings are the settings in force, and what is no part of schild.yaml.
type Settings struct {
	*config.Site
	// BehaviourChange is what people changed in the settings of the module
	// schild.behaviour, as stored. DashboardLimits are the rate limits they made.
	BehaviourChange json.RawMessage
	DashboardLimits []config.RateLimit
	// InstalledAt is the first start of the data directory, zero when unknown.
	InstalledAt time.Time
}

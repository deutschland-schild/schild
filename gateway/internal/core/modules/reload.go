package modules

import (
	"context"
	"time"

	"github.com/deutschland-schild/schild/contract/config"
)

// What a reload and the modules know of each other.

// LocksWebsites is a module that keeps visitors out of websites. While a
// website is locked, a reload that changes how it is served is refused: it
// could open the website.
//
// TEMPORARY: the comparison becomes a check of accesslock itself (RFC-0174).
type LocksWebsites interface {
	// LockedWebsites are the ids of the websites that are locked now.
	LockedWebsites() []string
}

// PausesChangesDuringReload is a service that changes nothing of its own while a config is
// checked and swapped. Otherwise a website could be locked after the check has found it open,
// and the new config would serve it without the lock.
//
// A change waits for the end of the pause, it is not refused. What is in force stays in
// force, so requests are answered as before.
type PausesChangesDuringReload interface {
	// PauseChanges returns when no change runs any more. When another pause runs, it waits
	// for the end of that one first.
	PauseChanges()
	// ResumeChanges ends the pause. It follows each PauseChanges exactly once, also when the
	// config was refused.
	ResumeChanges()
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
	// InstalledAt is the first start of the data directory, zero when unknown.
	InstalledAt time.Time
}

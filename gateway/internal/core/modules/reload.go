package modules

import (
	"context"

	"github.com/deutschland-schild/schild/contract/config"
)

// What a reload and the modules know of each other.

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

// HasStartOnlySettings is a factory with settings that work from the start of the gateway to
// its end. A reload that changes one is refused.
type HasStartOnlySettings interface {
	// StartOnlyChanges are the settings that differ from those of running, by their key
	// (cluster.name). running is the factory under the same ID in the first config, nil
	// without one.
	StartOnlyChanges(running SchildServiceFactory) []string
}

// HasWebsiteSettings is a module with settings that follow the name of a website.
type HasWebsiteSettings interface {
	// HasSettings reports whether the website has any.
	HasSettings(website string) bool
}

// UsesSettings is a module that prepares the settings instead of reading
// SchildCore.Config at each use.
type UsesSettings interface {
	// UseSettings is called with the settings of the config before the module
	// gets its first request, and after each change in the dashboard. All
	// modules of the config are there to be found by then.
	UseSettings(ctx context.Context, s Settings)
}

// ChangesSettings is a module with settings of schild.yaml that people change while the
// gateway runs. It keeps what they changed.
type ChangesSettings interface {
	// ChangeSettings puts what people changed into settings, which have the values of the
	// config file. The core asks after Connect of the first config, for the check of each
	// reload, and after SchildCore.UpdateSettings. Two calls never run at the same time.
	ChangeSettings(settings *config.Site)
}

// ChecksChangedSettings is a service with settings of its own that people change while the
// gateway runs. They may do so between the check of a new config and its start.
type ChecksChangedSettings interface {
	// CheckChangedSettings returns an error when what people changed does not fit the config of
	// this service. The core asks right before the service takes over, and an error keeps the
	// config before in force.
	CheckChangedSettings() error
}

// ReloadsOnSignal is a service that reads files of the operator again after SIGHUP (ADR-0003).
type ReloadsOnSignal interface {
	// ReloadOnSignal says in the log what came of it: nobody is there to read an error.
	ReloadOnSignal(ctx context.Context)
}

// Settings are the settings in force.
type Settings struct{ *config.Site }

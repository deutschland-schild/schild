package modules

import (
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

// HasPreflightLines is a SchildServiceFactory (not a SchildService) with lines of its own
// in `schild preflight`. The command asks a fresh value of each module of the build, before
// Build and without a gateway.
type HasPreflightLines interface {
	// PreflightLines says what the module finds on this host for cfg. A line starts with
	// "ok        ", "note      " or "WARN      ", and names no secret.
	PreflightLines(cfg *config.Site, getenv func(string) string) []string
}

// HasCaddyfile is a SchildServiceFactory (not a SchildService) with Caddyfile config of its own: the
// websites that are added while the gateway runs. One module of a build can be
// it.
//
// The core puts the text behind the Caddyfile of the operator before Caddy reads
// it, at every start and reload, so there is no moment without these websites,
// and every check sees them. `schild reload` does that in a process of its own,
// before Caddy makes any module of the new config. So the core asks a fresh
// value of each module of the build, before Build, and the module has nothing but
// the data directory to answer from.
type HasCaddyfile interface {
	// Caddyfile returns the text, "" for none. After an error a start goes on
	// without it, and a reload is refused.
	Caddyfile(dataDir string) (string, error)
}

// ChangesCaddyfile is the SchildService of a HasCaddyfile.
type ChangesCaddyfile interface {
	// CaddyfileChanging: a text is being loaded (RunningCaddyfile), and
	// HasCaddyfile does not return it yet. A reload in between would take it
	// away again, and is refused.
	CaddyfileChanging() bool
}

// RunningCaddyfile is the Caddyfile this gateway runs, for a HasCaddyfile that
// changes its text.
type RunningCaddyfile interface {
	// Additional is the text that runs behind the Caddyfile of the operator. ok
	// is false before the first config runs, and once the gateway stops.
	Additional() (text string, ok bool)
	// LoadAdditional puts text in its place, with every check of a reload.
	// loaded is false when it runs already. The load is a reload: it returns
	// after the modules of the config before were stopped, that of the caller
	// too. So call it without a lock that New, Start or Stop take.
	LoadAdditional(text string) (loaded bool, err error)
}

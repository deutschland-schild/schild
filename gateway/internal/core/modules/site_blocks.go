package modules

// ProvidesSiteBlocks is a SchildServiceFactory with site blocks of its own for the Caddyfile:
// the websites that are added while the gateway runs.
//
// The core puts the text behind the Caddyfile of the operator before Caddy reads
// it, at every start and reload, so there is no moment without these websites,
// and every check sees them. `schild reload` does that in a process of its own,
// before Caddy makes any module of the new config. So the core asks a fresh
// value of each module of the build, before Build, and the module has nothing but
// the data directory to answer from.
//
// Several modules can do it. The core keeps the text of each apart and names the module to
// the operator. It refuses a text with anything but site blocks in it (global options,
// snippets, named routes), one that listens where the Caddyfile does not, and two modules
// that name the same host. A start goes on without the site blocks that listen elsewhere, and
// a reload is refused.
type ProvidesSiteBlocks interface {
	// SiteBlocks returns the text, "" for none. After an error a start goes on
	// without it, and a reload is refused.
	SiteBlocks(dataDir string) (string, error)
}

// LoadsSiteBlocks is the service of a factory that adds site blocks (ProvidesSiteBlocks), when it
// changes them while the gateway runs (RunningCaddyfile).
type LoadsSiteBlocks interface {
	// LoadingSiteBlocks reports whether a text is being loaded right now
	// that SiteBlocks of the factory does not return yet. A reload in
	// between would take it away again, and is refused.
	LoadingSiteBlocks() bool
}

// RunningCaddyfile is the Caddyfile this gateway runs, for a module that changes the site
// blocks it has added. It sees and changes its own only.
type RunningCaddyfile interface {
	// AddedSiteBlocks is the text of this module that runs. ok
	// is false before the first config runs, and once the gateway stops.
	AddedSiteBlocks() (text string, ok bool)
	// LoadSiteBlocks puts text in its place, with every check of a reload.
	// loaded is false when it runs already. The load is a reload: it returns
	// after the modules of the config before were stopped, that of the caller
	// too. So call it without a lock that New, Start or Stop take.
	LoadSiteBlocks(text string) (loaded bool, err error)
}

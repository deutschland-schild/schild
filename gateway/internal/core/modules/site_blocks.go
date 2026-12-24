package modules

// AddsSiteBlocks is a SchildServiceFactory with site blocks of its own for the Caddyfile:
// the websites that are added while the gateway runs. One module of a build can be it.
//
// The core puts the text behind the Caddyfile of the operator before Caddy reads
// it, at every start and reload, so there is no moment without these websites,
// and every check sees them. `schild reload` does that in a process of its own,
// before Caddy makes any module of the new config. So the core asks a fresh
// value of each module of the build, before Build, and the module has nothing but
// the data directory to answer from.
type AddsSiteBlocks interface {
	// SiteBlocks returns the text, "" for none. After an error a start goes on
	// without it, and a reload is refused.
	SiteBlocks(dataDir string) (string, error)
}

// LoadsSiteBlocks is the service of a factory that adds site blocks (AddsSiteBlocks).
type LoadsSiteBlocks interface {
	// LoadingSiteBlocks reports whether a text is being loaded right now
	// (RunningCaddyfile) that SiteBlocks of the factory does not return yet. A reload in
	// between would take it away again, and is refused.
	LoadingSiteBlocks() bool
}

// NeverLoadsSiteBlocks is for a build without such a module.
var NeverLoadsSiteBlocks LoadsSiteBlocks = neverLoadsSiteBlocks{}

type neverLoadsSiteBlocks struct{}

func (neverLoadsSiteBlocks) LoadingSiteBlocks() bool { return false }

// RunningCaddyfile is the Caddyfile this gateway runs, for a module that changes the site
// blocks it has added.
type RunningCaddyfile interface {
	// AddedSiteBlocks is the text that runs behind the Caddyfile of the operator. ok
	// is false before the first config runs, and once the gateway stops.
	AddedSiteBlocks() (text string, ok bool)
	// LoadSiteBlocks puts text in its place, with every check of a reload.
	// loaded is false when it runs already. The load is a reload: it returns
	// after the modules of the config before were stopped, that of the caller
	// too. So call it without a lock that New, Start or Stop take.
	LoadSiteBlocks(text string) (loaded bool, err error)
}

package modules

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

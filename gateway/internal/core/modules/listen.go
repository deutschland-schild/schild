package modules

import "context"

// EndsCalls is a module with a server of its own whose calls change something.
type EndsCalls interface {
	// EndCalls is called once when the gateway ends, before any module stops: what
	// a call still writes, such as its audit entry, must be stored first. It takes
	// no new calls, ends those that wait for something new, and returns when the
	// others have their answer or ctx ends. A reload does not call it.
	EndCalls(ctx context.Context)
}

// ProvidesOwnListener is a SchildServiceFactory (not a SchildService) whose service opens a
// listener with an address from its settings. The core refuses a config where a website
// or another listener of schild has that address (ADR-0007). It asks once the settings
// are checked and before Build: the adapter and `caddy validate` build no service.
type ProvidesOwnListener interface {
	OwnListener() OwnListener
}

// ChecksOwnListener is a SchildServiceFactory that knows before Build whether its listener
// would open, such as one with a certificate. A check of a config alone binds no address.
type ChecksOwnListener interface {
	// CheckOwnListener refuses the config. It is asked with the settings checked.
	CheckOwnListener() error
}

// OwnListener is a listener schild opens for itself, besides the ones of the websites.
type OwnListener struct {
	// Setting is the key of the address, as an error names it.
	Setting string
	// Address is host:port. Without one there is nothing to check.
	Address string
	// Opens: the settings switch it on. With false no other listener of schild may
	// have the address either, but a website may.
	Opens bool
}

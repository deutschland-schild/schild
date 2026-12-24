package dynamic_routes

import "errors"

// Any other error of Put or Delete says that the route breaks a rule of contract/routes, or
// that Caddy or a check of schild refused to load the routes.
var (
	ErrHostTaken = errors.New("another route has the host")
	// ErrNotStored: the record of the group, or routes.json on a single gateway, could not
	// be written. The same call may pass later.
	ErrNotStored = errors.New("the change could not be stored")
	// ErrUnreadable: what this gateway stored is there and cannot be read.
	ErrUnreadable = errors.New("the stored routes cannot be read")
)

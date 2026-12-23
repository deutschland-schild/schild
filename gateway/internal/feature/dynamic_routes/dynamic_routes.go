package dynamic_routes

import (
	"context"
	"errors"

	"github.com/deutschland-schild/schild/contract/routes"
)

// DynamicRoutes are the websites that are added while the gateway runs.
type DynamicRoutes interface {
	// List returns the routes sorted by id. An error means that they are not known, so
	// there is never an empty list instead.
	List() ([]routes.Route, error)
	// Get has found false for a route this gateway does not have. An error means that it
	// is not known, as for List.
	Get(id string) (route routes.Route, found bool, err error)
	// Put adds a route, or replaces the one with its id. It returns when Caddy serves the
	// route and it is stored. After an error nothing changed, unless the text says that
	// the routes of before are not loaded again yet.
	Put(ctx context.Context, route routes.Route) error
	// Delete removes a route, with the same promise as Put. It returns os.ErrNotExist for
	// a route this gateway does not have.
	Delete(ctx context.Context, id string) error
}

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

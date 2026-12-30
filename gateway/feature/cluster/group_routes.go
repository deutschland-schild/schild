package cluster

import (
	"errors"

	contract "github.com/deutschland-schild/schild/contract/cluster"
	"github.com/deutschland-schild/schild/contract/routes"
)

// GroupRoutes are the records of the class routes in the store of this gateway,
// for the module that takes them. Each method is one of mesh.Node.
type GroupRoutes interface {
	// State returns the records that are the state, Get the one of a route, nil
	// for none. Gen moves with every change of the store.
	State() ([]*contract.Record, error)
	Get(id string) (*contract.Record, error)
	Gen() uint64

	// CanWrite looks whether the store takes a write now.
	CanWrite() error
	// Publish writes the record of a route, PublishRemoval that of its removal.
	Publish(r routes.Route) (*contract.Record, error)
	PublishRemoval(id string) (*contract.Record, error)
	// PublishNew writes the record of a route only when the group holds none of
	// its id, a removal included, and returns ErrHeld otherwise.
	PublishNew(r routes.Route) (*contract.Record, error)
	// CancelNew notes that a route is not handed over with PublishNew; note says
	// which one. It returns ErrHeld as PublishNew does. CancelledNew returns the
	// notes by id, ForgetCancelled removes one.
	CancelNew(id, note string) error
	CancelledNew() (map[string]string, error)
	ForgetCancelled(id string) error
	// Keep stores a copy of a route that the group replaced.
	Keep(id string, route []byte) error

	// Synced: this gateway knows what the group holds. Stale: it was away for
	// longer than a removal is remembered. TakesGroupState: and a member brought
	// it in step since. Removed: it is no member any more.
	Synced() bool
	Stale() bool
	TakesGroupState() bool
	Removed() bool
}

// ErrHeld: the group holds a record of the route.
var ErrHeld = errors.New("the group holds a record of this route")

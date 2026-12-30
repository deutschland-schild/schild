package cluster

import (
	"time"

	contract "github.com/deutschland-schild/schild/contract/cluster"
)

// GroupRecords are the records of the group in the store of this gateway
// (contracts/cluster.md). *mesh.Node is one.
type GroupRecords interface {
	// ID and Name are those of this gateway. Removed: it is no member any more,
	// and what it writes reaches nobody.
	ID() string
	Name() string
	Removed() bool
	// State returns the records of a class, Get one of them, nil for none.
	State(class string) ([]*contract.Record, error)
	Get(class, id string) (*contract.Record, error)
	Publish(class, id string, body any, deleted bool, expires time.Time) (*contract.Record, error)
	// Drop removes a record from the store of this gateway alone.
	Drop(class, id string) error
}

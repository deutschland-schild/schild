package cluster

import (
	contract "github.com/deutschland-schild/schild/contract/cluster"
)

// TakesGroupRoutes is the module with the routes of the group (the class routes
// of contracts/cluster.md, section 5).
type TakesGroupRoutes interface {
	// TakeGroupRoute is told that rec, which another gateway wrote, is in the
	// store. It runs in the goroutine of the sync, one record at a time.
	TakeGroupRoute(rec *contract.Record)
}

// NoTakerOfGroupRoutes does nothing with a route. It stands for the module in a build
// without it: the record stays in cluster.db, and the group hands it on.
var NoTakerOfGroupRoutes TakesGroupRoutes = noTakerOfGroupRoutes{}

type noTakerOfGroupRoutes struct{}

func (noTakerOfGroupRoutes) TakeGroupRoute(*contract.Record) {}

var _ TakesGroupRoutes = noTakerOfGroupRoutes{}

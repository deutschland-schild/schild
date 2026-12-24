package cluster

import (
	"context"
	"net/netip"
	"time"
)

// ProvidesMembership is the module before anything is built, with the settings of its config.
type ProvidesMembership interface {
	// Membership is nil without cluster.enabled: this gateway runs alone.
	Membership() *Membership
}

// Membership is what a group changes in the config of Caddy, which is made before the
// gateway joined.
type Membership struct {
	// DrainGrace is how long running requests may take at the end of the process.
	DrainGrace time.Duration
}

// Cluster is the service of the module: who this gateway is in its group, and the group.
type Cluster interface {
	// Identity is known from Connect on.
	Identity() Identity
	// Group is nil without cluster.enabled.
	Group() Group
}

// Alone is a gateway without a group. It stands for the module in a build without it.
var Alone Cluster = alone{}

type alone struct{}

func (alone) Identity() Identity { return Identity{} }

func (alone) Group() Group { return nil }

// Group is this gateway as a node of its group. It goes on through a reload: it takes part
// from the Start of the first service of the module to the Stop of the last one.
type Group interface {
	// Records and Routes are nil before the node has started.
	Records() GroupRecords
	Routes() GroupRoutes

	// Files is nil before the node has started, and without a Caddyfile.
	Files() Files

	// Status, Reasons and Erased are for the dashboard: the group as this gateway
	// sees it, its hints for the overview, and an address that was erased here.
	// Erased waits a moment for the others and says which of them have the erasure.
	Status() GroupStatus
	Reasons() []string
	Erased(ctx context.Context, client netip.Addr, keepIncidents bool) *ErasureNodes
}

// Files are the certificates of the group, for the storage of Caddy.
type Files interface {
	// Changed: the file key of the storage was written or deleted on this
	// gateway. It returns at once; the group gets the change shortly after.
	Changed(key string)
	// ChangedNow is Changed for a challenge token: it returns when every
	// gateway this one reaches holds it, or after two seconds.
	ChangedNow(ctx context.Context, key string)
	Lock(ctx context.Context, name string) error
	Unlock(ctx context.Context, name string)
}

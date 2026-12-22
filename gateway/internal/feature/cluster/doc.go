// Package cluster is what the gateway knows of its group (ADR-0010,
// contracts/cluster.md): several gateways that share settings, blocks, logins,
// certificates and what they counted. What a feature shares it says itself
// (modules.HasSharedValues, HasSharedTables, SharesBlocks and the like).
package cluster

import (
	"context"
	"net/netip"

	"github.com/deutschland-schild/schild/gateway/internal/core/jobs"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
)

// Group is this gateway as a node of its group. The gateway has none without
// cluster.enabled. It goes on through a reload.
//
// The gateway starts it before the other services, and ends it in three steps:
// Leave, Stop with the other background work, and Close.
type Group interface {
	modules.SchildService

	// Records and Routes are nil before Start.
	Records() modules.GroupRecords
	Routes() modules.GroupRoutes
	// Jobs are the notes and the lock for work that one gateway does for all.
	Jobs() (jobs.Store, jobs.Lead)

	// Files is nil before Start, and without a Caddyfile.
	Files() Files

	// InService: the balancer may send requests. False until this gateway has what
	// its group holds, and from Leave on.
	InService() bool
	// Leave takes this gateway out of service and tells the others at once.
	Leave()
	Leaving() bool

	// Status, Reasons and Erased are for the dashboard: the group as this gateway
	// sees it, its hints for the overview, and an address that was erased here.
	// Erased waits a moment for the others and says which of them have the erasure.
	Status() modules.GroupStatus
	Reasons() []string
	Erased(ctx context.Context, client netip.Addr, keepIncidents bool) *modules.ErasureNodes

	// SetConfig is told schild.yaml and the rules of rules.d as they were loaded.
	// The group compares a hash of them, and nothing of them leaves this gateway.
	SetConfig(schildYAML []byte, localRules string)

	// Close closes the store of the group. The behaviour, the audit log and the
	// monitoring have ended before.
	Close()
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

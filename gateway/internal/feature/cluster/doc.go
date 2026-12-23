// Package cluster is what the gateway knows of its group (ADR-0010,
// contracts/cluster.md): several gateways that share settings, blocks, logins,
// certificates and what they counted. What a feature shares it says itself
// (cluster.HasSharedValues, HasSharedTables, SharesBlocks and the like).
package cluster

import (
	"context"
	"log/slog"
	"net/netip"
	"time"

	"github.com/deutschland-schild/schild/gateway/internal/core/jobs"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/core/ratelog"
)

// Joiner is the module before anything is built, with the settings of its config.
type Joiner interface {
	// Membership is nil without cluster.enabled: this gateway runs alone.
	Membership() *Membership
	// StartOnlyChanges are the settings that differ from those of running, by their key
	// (cluster.name). A node joins its group once, so a reload cannot change one.
	StartOnlyChanges(running Joiner) []string
	// Join takes this gateway into the group of cluster.secret_file, and says who it is
	// there. The audit log and every hash need that first. nodeName is its name when the
	// settings of the group give it none. An error refuses the start: with
	// cluster.enabled a gateway never runs alone.
	Join(nodeName, dataDir string, log *slog.Logger) (Identity, error)
}

// Membership is what a group changes for a gateway before it joined: in the config of
// Caddy, which is made first, and in how it stops.
type Membership struct {
	Listen string // the address of the mesh
	// DrainDelay is how long a gateway serves on after it left traffic, DrainGrace how
	// long running requests may take after that.
	DrainDelay, DrainGrace time.Duration
}

// Identity is empty but for the name for a gateway that belongs to no group yet. Open
// refuses it.
type Identity struct {
	Name   string // of this gateway in its group
	NodeID string
	// HashKey keys the hashes the gateways compare with each other.
	HashKey *[16]byte
}

// HasGroup is the service of the module.
type HasGroup interface {
	// Group is nil without cluster.enabled.
	Group() Group
}

// Group is this gateway as a node of its group. It goes on through a reload, so the
// gateway starts and ends it, and not the service of a config: Open and Start when it
// starts, before the other services start; Leave, Stop with the other background work,
// and Close when it ends.
type Group interface {
	// Open binds the port of the mesh. gateway is what the group asks of this one.
	Open(gateway Gateway) error
	Start()
	// Stop returns at once. The gateway waits for all background work together.
	Stop()

	// Records and Routes are nil before Start.
	Records() GroupRecords
	Routes() GroupRoutes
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
	Status() GroupStatus
	Reasons() []string
	Erased(ctx context.Context, client netip.Addr, keepIncidents bool) *ErasureNodes

	// SetConfig is told schild.yaml and the rules of rules.d as they were loaded.
	// The group compares a hash of them and of its own settings, and nothing of them
	// leaves this gateway.
	SetConfig(schildYAML []byte, localRules string)

	// Close closes the store of the group. The behaviour, the audit log and the
	// monitoring have ended before.
	Close()
}

// Of is the group of the gateway core belongs to, nil without cluster.enabled and in a
// build without the module. Call it when it is needed, not in Build, as modules.Find.
func Of(core modules.SchildCore) Group {
	m, ok, err := modules.Find[HasGroup](core)
	if err != nil {
		ratelog.Error(core.Log, "cluster", "err", err)
	}
	if !ok {
		return nil
	}
	return m.Group()
}

// RecordsOf are the records of that group, nil without one.
func RecordsOf(core modules.SchildCore) GroupRecords {
	if group := Of(core); group != nil {
		return group.Records()
	}
	return nil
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

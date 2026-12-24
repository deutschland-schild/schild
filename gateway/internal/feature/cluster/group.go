package cluster

import (
	"context"
	"log/slog"
	"net/netip"
	"time"

	"github.com/deutschland-schild/schild/gateway/internal/core/jobs"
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
	// TakeOver is called when the config of this service comes into force, before the
	// group opens and at each reload. From then on the group, which outlives the config,
	// calls the modules of this config.
	TakeOver()
}

// Alone is a gateway without a group. It stands for the module in a build without it.
var Alone HasGroup = alone{}

type alone struct{}

func (alone) Group() Group { return nil }

func (alone) TakeOver() {}

// Group is this gateway as a node of its group. It goes on through a reload: it takes part
// from the Start of the first service of the module to the Stop of the last one. The gateway
// calls Open before that, and Leave when it is about to end.
type Group interface {
	// Open binds the port of the mesh. gateway is what the group asks of this one.
	Open(gateway Gateway) error

	// Records and Routes are nil before the node has started.
	Records() GroupRecords
	Routes() GroupRoutes
	// Jobs are the notes and the lock for work that one gateway does for all.
	Jobs() (jobs.Store, jobs.Lead)

	// Files is nil before the node has started, and without a Caddyfile.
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

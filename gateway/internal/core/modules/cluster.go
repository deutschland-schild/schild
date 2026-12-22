package modules

import (
	"context"
	"errors"

	contract "github.com/deutschland-schild/schild/contract/cluster"
	"github.com/deutschland-schild/schild/contract/routes"
	"github.com/deutschland-schild/schild/gateway/internal/core/jobs"
)

// What the group of gateways (ADR-0010) and the modules that share a value or
// a job with it know of each other.

// HasSharedValues is a module with values the gateways of a group share.
type HasSharedValues interface {
	SharedValues() []SharedValue
}

// SharedValue is a JSON object or list in schild.db that every gateway of a group
// has. The group sees a change of it by itself; the module does not tell it.
type SharedValue struct {
	// Key is the key of the value in schild.db.
	Key string
	// Depth is how deep the object is cut into entries. Two gateways that
	// change different entries both keep their change. With 2, in
	// {"entries": {"shop.example": {…}}} each website is one entry.
	Depth int
	// ListID, when set, says that the value is a list of objects and no object:
	// each is one entry, named by this field.
	ListID string
	// Take stores value and makes it effective. old is what schild.db held
	// when the group put value together: Take stores with store.Swap, so that a
	// change made here meanwhile is not lost.
	Take func(ctx context.Context, old, value []byte) error
	// OnceForGroup: every gateway makes this value at its first start, and a
	// group needs a single one, such as the keys behind a cookie. One gateway
	// hands its own over, the others wait for it and take it. What lies below
	// "entries", the settings by website, does not wait. Only one value of a
	// build can be of this kind.
	OnceForGroup bool
}

// HasGroupJobs is a module with work that is done once per period: by one
// gateway for its whole group, or by a gateway that has no group for itself.
type HasGroupJobs interface {
	GroupJobs() []GroupJob
}

// GroupJob is such work. A reload makes the modules anew, so each look and each
// run asks the module that runs then.
type GroupJob struct {
	// Name is the same on every gateway (jobs.ValidName).
	Name string
	// Schedule says when the job is due. It is asked once a second.
	Schedule func() jobs.Schedule
	// Run does the work of one period. After an error it is called again
	// (jobs.Task).
	Run func(ctx context.Context, run *jobs.Run) error
}

// HostReports is the module with the reports of the server check (FEAT-16).
// The group brings the report of each gateway to the others and shares which
// findings are accepted; the monitoring reads the system of this server from
// the report. Without host_check in schild.yaml there is no report, and none of
// another gateway is stored.
type HostReports interface {
	// LocalReportRaw returns the newest report of this server; ok is false
	// without one.
	LocalReportRaw(ctx context.Context) (info HostReportInfo, report []byte, ok bool, err error)
	// PeerDigest returns the digest of the stored report of another gateway,
	// "" without one.
	PeerDigest(ctx context.Context, node string) (string, error)
	// UpsertPeerReport checks and stores the report of another gateway.
	UpsertPeerReport(ctx context.Context, node, hostname, digest string, report []byte) error
	// RemovePeer drops what is stored of a gateway that left the group.
	RemovePeer(ctx context.Context, node string) error
	// DumpClusterAccepted returns the accepted findings of all gateways as a
	// JSON object; self is this node. They lie in a table, so they are no
	// SharedValue. SwapClusterAccepted stores value in their place, or returns
	// store.ErrChanged when they are not old any more.
	DumpClusterAccepted(ctx context.Context, self string) ([]byte, error)
	SwapClusterAccepted(ctx context.Context, self string, old, value []byte) error
}

// HostReportInfo is what a gateway tells the others of its newest report.
type HostReportInfo struct {
	Digest    string `json:"digest"`
	ReportID  string `json:"report_id"`
	StartedAt string `json:"started_at"`
	Hostname  string `json:"hostname"`
}

// TakesGroupRoutes is the module with the routes of the group (the class routes
// of contracts/cluster.md, section 5).
type TakesGroupRoutes interface {
	// TakeGroupRoute is told that rec, which another gateway wrote, is in the
	// store. It runs in the goroutine of the sync, one record at a time.
	TakeGroupRoute(rec *contract.Record)
}

// GroupRoutes are the records of the class routes in the store of this gateway,
// for the module that takes them. Each method is a method of cluster.Node.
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

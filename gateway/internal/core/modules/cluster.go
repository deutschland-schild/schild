package modules

import (
	"context"
	"errors"
	"net/netip"
	"time"

	contract "github.com/deutschland-schild/schild/contract/cluster"
	cm "github.com/deutschland-schild/schild/contract/monitoring"
	"github.com/deutschland-schild/schild/contract/routes"
	"github.com/deutschland-schild/schild/gateway/internal/core/jobs"
	"github.com/deutschland-schild/schild/gateway/internal/feature/monitoring/reqring"
)

// What the group of gateways (ADR-0010) and the modules that share a value or
// a job with it know of each other.

// HasSharedValues is a module with values the gateways of a group share.
type HasSharedValues interface {
	SharedValues() []SharedValue
}

// SharedValue is a value that every gateway of a group has, cut into entries. Two
// gateways that change different entries both keep their change. The group sees a
// change of it by itself; the owner does not tell it.
//
// It is a JSON object, unless ListID, NameItem or Whole says otherwise.
type SharedValue struct {
	// Key is the key of the value in schild.db.
	Key string
	// Depth is how deep the object is cut into entries. With 2, in
	// {"entries": {"shop.example": {…}}} each website is one entry.
	Depth int
	// ListID, when set, says that the value is a list of objects: each is one
	// entry, named by this field.
	ListID string
	// NameItem, when set, says the same of a list whose objects have no such
	// field. An error: the item is none of this list, and a stored list with one
	// is not shared. valid false: the item is not taken from another gateway.
	NameItem func(item []byte) (name string, valid bool, err error)
	// Whole: the value is one entry, such as a key.
	Whole bool
	// Read, when set, returns the value in place of schild.db under Key. Take then
	// stores it where Read finds it.
	Read func(ctx context.Context) ([]byte, error)
	// Take stores value and makes it effective. old is what the group read when it
	// put value together: Take stores with store.Swap, so that a change made here
	// meanwhile is not lost. nil: storing it is all there is to do.
	Take func(ctx context.Context, old, value []byte) error
	// OnceForGroup: every gateway makes this value at its first start, and a
	// group needs a single one, such as the keys behind a cookie. One gateway
	// hands its own over, the others wait for it and take it. What lies below
	// "entries", the settings by website, does not wait. Only one value of a
	// build can be of this kind.
	OnceForGroup bool
}

// FollowsSharedKey is a module that holds a value of schild.db in memory which the
// group shares without a SharedValue: cut by its shape, field by field.
type FollowsSharedKey interface {
	// SharedKey is the key of the value in schild.db.
	SharedKey() string
	// FollowShared is told the value once a change of another gateway is stored,
	// empty when it was removed. The fields of an object can arrive one by one.
	FollowShared(ctx context.Context, value []byte)
}

// HasSharedTables is a module with tables the gateways of a group share.
type HasSharedTables interface {
	SharedTables() []SharedTable
}

// SharedTable is a table of schild.db that every gateway of a group has. Each row
// is an entry, as those of a SharedValue.
type SharedTable struct {
	// Class is the class of its records (contracts/cluster.md): ClassAccess or
	// ClassLogins.
	Class string
	// Name is its name in store.DumpShared, which knows its columns and which of
	// them name a row.
	Name string
	// Taken puts rows of other gateways in force, once they are stored. nil:
	// whoever needs them reads the table.
	Taken func(ctx context.Context)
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
// The group brings the report of each gateway to the others; the monitoring reads the system of this server from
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

// GroupRecords are the records of the group in the store of this gateway
// (contracts/cluster.md). *cluster.Node is one.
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

// SharesBlocks is the module with the blocks of clients as the group sees them:
// a block is a record of the class incident_blocks, and its end before its time
// a record of the class lifts.
type SharesBlocks interface {
	// JoinGroup brings the blocks here in line with the records of this gateway.
	// Before it nothing is shared; the connection to the others comes after it.
	JoinGroup()
	// RefuseBlock keeps the record of a block out of the store that is lifted or
	// whose client is erased. TakeBlock and TakeLift are told that a record of
	// another gateway is in it.
	RefuseBlock(rec *contract.Record) bool
	TakeBlock(rec *contract.Record)
	TakeLift(rec *contract.Record)
	// TakeAllBlocks takes every record that is in the store once more.
	TakeAllBlocks()
	// TakeErasure ends the blocks of a client from before its erasure.
	TakeErasure(client netip.Addr, rec *contract.Record)
	// GroupBlocks are the incidents of the blocks the group holds at now, to
	// compare them with the other gateways; the first of them is over at ends.
	GroupBlocks(now time.Time) (incidents []string, ends time.Time)
	// GroupBlockCount is how many this gateway holds.
	GroupBlockCount() int
}

// SharesMetrics is the module with the numbers of the monitoring, in buckets of
// 10 s, 1 min and 10 min. Every gateway keeps those of every other one.
type SharesMetrics interface {
	// SetSelf names this gateway among the nodes of its group.
	SetSelf(id, name string)
	// OpenNodes opens the history of the members, id to name, and removes that of
	// every other gateway.
	OpenNodes(members map[string]string)
	// Buckets returns the buckets this gateway counted itself, from a time on or
	// from the cursor of the page before. OwnGen moves with each of them.
	Buckets(resolution string, from time.Time, cursor string, limit int, now time.Time) (cm.MetricBucketPage, error)
	OwnGen() uint64
	// PutNodeBuckets stores those of another gateway and returns the start of the
	// newest one it took.
	PutNodeBuckets(id, name string, res cm.Resolution, items []cm.MetricBucket, now time.Time) (newest time.Time, err error)
}

// SharesRequests is the module with the single requests. A gateway of a group
// numbers those it serves, and the others ask for what came after the last one
// they have.
type SharesRequests interface {
	// Tee starts the numbers, and keeps the newest max requests in memory for the
	// others.
	Tee(max, maxBytes int)
	// Served returns the requests after a number, the lowest number that can
	// still be had, and the number to ask with next.
	Served(after uint64, limit, maxBytes int) (rows []reqring.RequestEntry, first, next uint64)
	// ServedNext is the number the next request gets. ServedEpoch names the run
	// of numbers: with another one they begin anew.
	ServedNext() uint64
	ServedEpoch() string
	// AddForeignWait stores requests of another gateway, in order, and waits while
	// the disk is behind. It returns how many it took before ctx ended. Backlog is
	// how many wait for the disk, and how many fit.
	AddForeignWait(ctx context.Context, rows []reqring.RequestEntry) int
	Backlog() (waiting, room int)
}

// SharesCounts is the module that counts requests for the whole group. The
// counts are JSON that only the module reads.
type SharesCounts interface {
	// ShareCounts starts to note what is counted here for the others. NewCounts
	// returns the notes since the last call, nil for none; TakeCounts adds those
	// of another gateway.
	ShareCounts()
	NewCounts() []byte
	TakeCounts(counts []byte)
	// AllCounts returns what this gateway holds, page by page, for one that
	// starts. next is the cursor of the page after it, below zero after the last.
	AllCounts(cursor int) (page []byte, next int, err error)
	// TakeAllCounts takes the pages of another gateway, all or none. raise: they
	// were taken before, so it only brings up what is below them. It leaves out
	// the clients skip is true for.
	TakeAllCounts(pages [][]byte, raise bool, skip func(client netip.Prefix) bool) error
}

// ForCluster is what the gateway does for the group. TEMPORARY, but for Running: until
// the settings, the rule exceptions and the gate are modules.
type ForCluster struct {
	// Running are the services of the config that runs now. SchildCore.Services are
	// those of one config, and the group goes on through a reload.
	Running func() []SchildService
	// Shares is what the gateway itself shares.
	Shares SharesOfCore
	// Retired are values an earlier build shared. This one neither hands them over
	// nor takes them.
	Retired map[string]bool
	// RetryRules builds the rules again when they did not build with what the group
	// sent. It is called before each look at the shared values.
	RetryRules func(ctx context.Context)
	// Ready: the gate is ready and this gateway is in service.
	Ready func() bool
	// Erase deletes what this gateway holds of a client that another gateway erased,
	// but for its blocks (SharesBlocks.TakeErasure).
	Erase func(ctx context.Context, client netip.Addr, e *contract.Erasure)
	// InstalledAt names the data directory by its first start, "" when unknown.
	InstalledAt func(ctx context.Context) string
	// StorageRoot is where Caddy keeps its certificates.
	StorageRoot func() string
}

// SharesOfCore is what a module that shares something says of itself.
type SharesOfCore interface {
	HasSharedValues
	HasSharedTables
}

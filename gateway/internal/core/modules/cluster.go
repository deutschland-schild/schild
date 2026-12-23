package modules

import (
	"context"
	"time"

	cm "github.com/deutschland-schild/schild/contract/monitoring"
	"github.com/deutschland-schild/schild/gateway/internal/core/jobs"
	"github.com/deutschland-schild/schild/gateway/internal/feature/monitoring/reqring"
)

// What the group of gateways (ADR-0010) and the modules that share a value or
// a job with it know of each other.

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

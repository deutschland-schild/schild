package monitoring

import (
	"time"

	cm "github.com/deutschland-schild/schild/contract/monitoring"
)

// SharedMetrics are the numbers of the monitoring as the group shares them, in buckets of
// 10 s, 1 min and 10 min. Every gateway keeps those of every other one:
// internal/metrics_exchange brings them over.
type SharedMetrics interface {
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

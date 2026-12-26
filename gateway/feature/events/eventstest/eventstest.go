// Package eventstest is what the tests of others need of the events and incidents
// (CODING_GUIDELINES.md, section 8). TEST ONLY.
package eventstest

import (
	"log/slog"

	"github.com/deutschland-schild/schild/gateway/feature/events/impl"
	"github.com/deutschland-schild/schild/gateway/feature/metrics"
	"github.com/deutschland-schild/schild/gateway/feature/storage/store"
)

// QueuedEventLog is the queue of the events and its writer.
type QueuedEventLog = impl.Log

// NewQueuedEventLog takes the events of node; Run writes them. database and counters may be nil.
func NewQueuedEventLog(database *store.Store, node string, counters *metrics.Metrics, log *slog.Logger) *QueuedEventLog {
	return impl.NewLog(database, node, counters, log)
}

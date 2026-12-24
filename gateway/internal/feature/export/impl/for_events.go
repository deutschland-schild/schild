package impl

import (
	"github.com/deutschland-schild/schild/gateway/internal/feature/events/stored_events"
	"github.com/deutschland-schild/schild/gateway/internal/feature/export/impl/export_record"
)

// OnEventsStored queues events. It never waits for a sink: what does not fit into a
// queue is dropped and counted.
func (e *ExportService) OnEventsStored(rows []*stored_events.EventRow) {
	if len(e.workers) == 0 || !e.cfg.EventsEnabled() || len(rows) == 0 {
		return
	}
	e.queuesClosedLock.RLock()
	if e.queuesClosed {
		e.queuesClosedLock.RUnlock()
		return
	}
	for _, r := range rows {
		if r == nil {
			continue
		}
		record := export_record.NewFromEvent(e.gatewayNodeID, e.cfg.IPMode, r)
		e.enqueueForAllSinks(record)
	}
	e.queuesClosedLock.RUnlock()
}

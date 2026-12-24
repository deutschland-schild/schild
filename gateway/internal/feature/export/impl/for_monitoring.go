package impl

import (
	"github.com/deutschland-schild/schild/gateway/internal/feature/export/impl/export_record"
	"github.com/deutschland-schild/schild/gateway/internal/feature/monitoring"
)

// ObservesRequests reports whether served requests are sent at all, that is, whether
// streams.requests is on and there is a sink. If not, OnRequestServed drops them.
func (e *ExportService) ObservesRequests() bool { return len(e.workers) > 0 && e.cfg.Streams.Requests }

// OnRequestServed queues a request, as OnEventsStored does with events.
func (e *ExportService) OnRequestServed(r monitoring.ServedRequest) {
	if !e.ObservesRequests() {
		return
	}
	e.queuesClosedLock.RLock()
	if e.queuesClosed {
		e.queuesClosedLock.RUnlock()
		return
	}
	record := export_record.NewFromRequest(e.gatewayNodeID, e.cfg.IPMode, r)
	e.enqueueForAllSinks(record)
	e.queuesClosedLock.RUnlock()
}

package core

import "github.com/deutschland-schild/schild/gateway/internal/feature/storage/store"

// eventsWritten gives a batch of the event log to the modules that take events.
func (gw *Gateway) eventsWritten(rows []*store.EventRow) {
	gw.handover.RLock()
	defer gw.handover.RUnlock()
	for _, m := range gw.modules.Load().takeEvents {
		m.OnEventsStored(rows)
	}
}

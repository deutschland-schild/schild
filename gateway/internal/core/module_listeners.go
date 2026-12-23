package core

import "github.com/deutschland-schild/schild/gateway/internal/core/store"

// eventsWritten gives a batch of the event log to the modules that take events.
func (a *App) eventsWritten(rows []*store.EventRow) {
	a.handover.RLock()
	defer a.handover.RUnlock()
	for _, m := range a.modules.Load().takeEvents {
		m.OnEventsStored(rows)
	}
}

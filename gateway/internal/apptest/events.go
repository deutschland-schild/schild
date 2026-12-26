//go:build !release

package apptest

import (
	"context"
	"github.com/deutschland-schild/schild/gateway/feature/events/eventstest"
	"github.com/deutschland-schild/schild/gateway/internal/core"
)

// EventsOf is the event log of gw, nil in a build without one.
func EventsOf(gw *core.Gateway) *eventstest.EventsService {
	for _, m := range gw.RunningModules() {
		if log, ok := m.(*eventstest.EventsService); ok {
			return log
		}
	}
	return nil
}

// checkEvents checks each event of gw against its schema. Called before the loops start.
func checkEvents(gw *core.Gateway) {
	if log := EventsOf(gw); log != nil {
		log.Validate = true
	}
}

// flushEvents waits until the events and incidents in the queue are stored.
func flushEvents(ctx context.Context, gw *core.Gateway) {
	if log := EventsOf(gw); log != nil {
		log.Flush(ctx)
		log.FlushIncidents(ctx)
	}
}

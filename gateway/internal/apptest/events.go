//go:build !release

package apptest

import (
	"context"

	"github.com/deutschland-schild/schild/gateway/internal/core"
	events_impl "github.com/deutschland-schild/schild/gateway/internal/feature/events/impl"
)

// EventsOf is the event log of gw, nil in a build without one.
func EventsOf(gw *core.Gateway) *events_impl.EventsService {
	for _, m := range gw.RunningModules() {
		if log, ok := m.(*events_impl.EventsService); ok {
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

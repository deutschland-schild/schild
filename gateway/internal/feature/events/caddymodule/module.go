// Package caddymodule registers the event log with Caddy, as schild.events.
package caddymodule

import (
	"context"

	"github.com/caddyserver/caddy/v2"

	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/core/state_pool"
	"github.com/deutschland-schild/schild/gateway/internal/feature/events/impl"
)

func init() {
	caddy.RegisterModule(new(EventsServiceFactory))
}

var eventsStates = state_pool.New[*impl.EventsState]()

// EventsServiceFactory is the Caddy module schild.events. Caddy makes one for every config, and
// Build makes the EventsService that runs. It has no settings.
type EventsServiceFactory struct{}

// CaddyModule gives the module its name in the config, schild.events.
func (*EventsServiceFactory) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{ID: "schild.events", New: func() caddy.Module { return new(EventsServiceFactory) }}
}

// Build takes over the queue of the config before.
func (*EventsServiceFactory) Build(_ context.Context, c modules.SchildCore) (modules.SchildService, error) {
	state := eventsStates.Take(c, func() *impl.EventsState { return impl.NewEventsState(c) })
	return impl.NewEventsService(state), nil
}

var _ modules.SchildServiceFactory = (*EventsServiceFactory)(nil)

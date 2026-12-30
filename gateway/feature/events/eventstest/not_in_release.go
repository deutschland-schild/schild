//go:build !release

package eventstest

import (
	"github.com/deutschland-schild/schild/gateway/feature/events/internal"
)

// EventsService is the service of the module.
type EventsService = internal.EventsService

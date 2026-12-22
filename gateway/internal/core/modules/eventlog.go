package modules

import "github.com/deutschland-schild/schild/gateway/internal/core/store"

// What the event log and the modules that follow it know of each other.

// EventLogObserver is a service that gets the events this gateway writes, never those
// of the other gateways of a group.
//
// During a reload every batch goes to one instance: to the old one until the new
// config takes over, then to the new one, even before its Start. No batch comes
// after Stop: when the gateway ends, the module stops after the last one. A reload
// does not wait for Stop, so it may send what is left; it can still run after the
// Cleanup of the Caddy module.
type EventLogObserver interface {
	// OnEventsStored gets a batch when it is stored. It must not wait, and must
	// not change the rows.
	OnEventsStored(rows []*store.EventRow)
}

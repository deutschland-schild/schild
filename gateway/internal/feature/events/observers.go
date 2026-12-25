package events

import "github.com/deutschland-schild/schild/gateway/internal/feature/events/stored_events"

// EventLogObserver gets the events this gateway writes, never those of the other gateways of a
// group. A module that is one says so in Connect: it finds ObservableEventLog and calls
// ObserveEvents.
//
// During a reload every batch goes to one instance: to the old one until the new
// config takes over, then to the new one, even before its Start. No batch comes
// after Stop: when the gateway ends, the module stops after the last one. A reload
// does not wait for Stop, so it may send what is left; it can still run after
// the old config has ended. Both rest on the slot of such a service,
// modules.StopSlotListeners.
type EventLogObserver interface {
	// OnEventsStored gets a batch when it is stored. It must not wait, and must
	// not change the rows.
	OnEventsStored(rows []*stored_events.EventRow)
}

// ObservableEventLog is the event log for those who follow it.
type ObservableEventLog interface {
	// ObserveEvents has observer get the events as long as this config runs. Called in Connect
	// only.
	ObserveEvents(observer EventLogObserver)
}

// NeverWritesEvents stands for the event log in a build without one: there is nothing to
// follow.
var NeverWritesEvents ObservableEventLog = noEventLog{}

func (noEventLog) ObserveEvents(EventLogObserver) {}

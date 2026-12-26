// Package events writes down what happened on this gateway: a request that was stopped, a
// block, a changed lock. The dashboard and the APIs list the events, and other modules send
// them on.
//
//   - A request never waits for the disk. Who has an event hands it over and goes on.
//   - An event is stored once, as the contract contract/events says (CloudEvents 1.0).
//   - Whoever follows the events gets each one, also over a reload and at the end of the
//     gateway.
//
// # API
//
// The API of this package is unstable: it can change in any release (RFC-0153).
//
//   - EventLog: a module finds it in Connect, emits events and has incidents stored. In a build
//     without this module it is NoEventLog, and nothing is written down.
//   - EventLogObserver: a module that wants every event registers in Connect
//     (ObservableEventLog.ObserveEvents). For now this is feature/export.
//   - CalledFromHotPath: the hot path has a number drawn for the block page. NoEvents stands for
//     the module in a build without it.
//   - Index has the columns to search an event by, and RowOf makes a stored event, for a
//     command of the host that writes one without a gateway.
//   - stored_events has the queries of the events and the incidents in schild.db, for the APIs
//     that list them. internal/events_tables defines the tables.
//
// # Implementation idea
//
//	Emit      puts the event into a queue and returns; a full queue drops it and counts it
//	the loop  stores what is in the queue every 200 ms, all in one transaction
//	then      it wakes the live streams, and hands the events to the observers
//
// An incident is what somebody who was blocked can name: its number stands on the block page.
// It has a queue and a loop of its own. Blocked requests of one client with one rule in one
// minute share a number: the first one makes the incident, and each later one only adds to its
// count, twice a second in one transaction for all (ADR-0011).
//
// The event of a request is made at its end, of the hot_path.FinishedRequest
// (internal/for_hot_path.go). The hot path decides whether there is one.
//
// The hourly summaries count in memory by outcome and country, and go to schild.db once a
// minute. Every request counts at its end, also one without an event. They may stay longer than the events, because no address is in them.
//
// The queues and the loops are in EventsState, which outlives a reload. A request that began
// before a reload ends with the modules it began with, and its event gets into the same queue
// as all others.
//
// # Implementation details
//
//   - The observers belong to one config. They change when EventsService starts: every batch
//     goes to those of one config, and the change waits for a batch on its way. So none is lost
//     and none comes after Stop.
//   - The loops end with the last config, in StopSlotEvents. They write what is left first, so
//     the observers, which stop later, see the last event.
//   - The events of the other gateways of a group come in through Ingest. They are stored and
//     shown, and go to no observer: the gateway that wrote them sends them on.
//   - In the test lab SCHILD_EVENTS_NDJSON_DIR names a folder that gets a copy of each event as
//     one line of JSON. A release build ignores it, because the retention does not reach that
//     file.
package events

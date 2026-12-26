// Package export exports events into other systems:
//
//   - event logs (e.g. if a firewall rule was reconfigured)
//   - request logs
//
// Supported transports:
//
//   - OTLP (OpenTelemetry)
//   - NATS (plain and JetStream)
//
// Reviewed by skurfuerst on 12/2026.
//
// # API
//
// The API of this package is unstable: it can change in any release (RFC-0153).
//
// Nobody asks this module. It is told of each event (events.EventLogObserver) and of each
// request (monitoring.RequestObserver).
//
// # Implementation idea
//
// One record for each event or request goes to every target of the config:
//
//	event ----+              +--> queue --> worker --> OTLPSink --> OTLP endpoint
//	          +--> record ---+
//	request --+              +--> queue --> worker --> NATSSink --> NATS server
//
// Each target (package sink) has its own queue and worker, so a slow one holds up nobody.
//
// # Implementation details
//
//   - record: IP addresses are truncated, unless ip_mode says otherwise.
//   - queue: when it is full, the record is dropped and counted (schild_export_dropped_total).
//   - A record that could not be sent counts as dropped too. Nothing is sent twice.
//   - worker: sends in batches (batch_size, flush_interval_ms).
package export

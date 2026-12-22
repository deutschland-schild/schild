// Package impl sends one record per event or request to every target of the config:
//
//	event ----+              +--> queue --> worker --> otlpSink --> OTLP endpoint
//	          +--> record ---+
//	request --+              +--> queue --> worker --> natsSink --> NATS server
//
// Each target has its own queue and worker, so a slow one holds up nobody.
//
//   - record: IP addresses are truncated, unless ip_mode says otherwise
//   - queue: when it is full, the record is dropped and counted (schild_export_dropped_total)
//   - worker: sends in batches (batch_size, flush_interval_ms)
package impl

// Package impl sends records, one per event or request, to every target of the config:
//
//   - each target has its own queue and its own worker, so a slow one holds up nobody
//   - a full queue drops the record and counts it (schild_export_dropped_total)
//   - a worker sends in batches (batch_size, flush_interval_ms)
//   - IP addresses are truncated, unless ip_mode says otherwise
package impl

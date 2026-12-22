// Package export exports events into other systems:
//
//   - event logs (e.g. if a firewall rule was reconfigured)
//   - request logs
//
// Supported transports:
//
//   - OTLP (OpenTelemetry)
//   - NATS (plain and JetStream)
package export

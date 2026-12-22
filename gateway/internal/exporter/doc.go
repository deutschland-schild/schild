// Package exporter streams this node's own local events and optional request
// records to external sinks (OTLP/HTTP, NATS) configured in schild.yaml
// (RFC-0145). Every sink runs behind its own bounded queue and background
// worker so a slow or unreachable target never slows down HTTP requests or
// SQLite.
package exporter

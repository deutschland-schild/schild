// Package export sends the events of this gateway, and served requests if
// configured, to OTLP or NATS. A slow target loses records, visitors never wait.
package export

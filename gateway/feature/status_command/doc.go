// Package status_command says on the host how the gateway is doing.
//
// # Problem
//
// Two ask from outside whether schild works:
//
//   - a person on the server: what runs here, where is the dashboard, and does it answer?
//   - the health check of a container: is it ready, yes or no?
//
// # API
//
// The API of this package is unstable: it can change in any release (RFC-0153).
//
// It is two commands only. A running gateway has no part of it:
//
//   - `schild status`: profile, backend, allowlist, and whether each listener answers
//   - `schild health`: exit 0 when the gateway is ready
//
// # Implementation idea
//
// Both ask a running gateway over its own listeners, and `schild status` reads the rest from
// the files next to it:
//
//	config ------------+
//	schild.db ---------+--> schild status --> lines for a person
//	GET /readyz -------+
//
// So `schild status` has an answer while the gateway is stopped, too.
//
// # Implementation details
//
//   - What a module knows its factory says from the config: the dashboard its address
//     (dashboard.ReadsListener), the allowlist the number of its entries
//     (allowlist.CountsConfigEntries).
//   - Settings of the dashboard that a start would not apply come from
//     preflight.DroppedSettings, in the words of `schild preflight`.
//   - A listener with a certificate is asked over TLS 1.3, and its own certificate is
//     trusted.
//   - A listener that does not answer is a line, no error.
package status_command

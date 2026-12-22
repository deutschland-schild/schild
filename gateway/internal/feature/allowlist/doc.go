// Package allowlist knows the own addresses, so that nobody locks themselves out:
//
//   - addresses, ranges and DynDNS names (e.g. 203.0.113.7, 203.0.113.0/24, home.dyndns.example)
//   - of the operator, for every website, or of a single website
//   - until a date, or for good
//
// Levels of an entry:
//
//   - no_block: requests are checked and recorded, never blocked
//   - bypass_waf: requests are not checked at all. Only the operator can set it
//
// The list is sent to no third party, and requests of own addresses never produce
// signals.
package allowlist

// Package allowlist knows the own addresses, so that nobody locks themselves out.
//
// # Problem
//
// Whoever works on a website looks like an attacker now and then: many requests, unusual
// input, a wrong password. Their address goes on the list:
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
//
// # API
//
// The API of this package is unstable: it can change in any release (RFC-0153).
//
// Allowlist says whether an address is an own one. Others ask it, e.g. so that no own
// address gets into the firewall of the host. The hot path asks for the client of every
// request (CalledFromHotPath).
//
// The entries are changed in three places:
//
//   - the config, by the operator
//   - the dashboard (DashboardEndpoints) and `schild allow`, for the operator
//   - a portal, for the website of its customer (IntegrationEndpoints)
//
// EditsAllowlist is for those who change an entry together with something else, such as the
// release of a client.
//
// # Implementation idea
//
// The entries lie in memory, and a request reads them without a lock:
//
//	config -------+
//	              +--> Reload --> AllowlistState <-- Lookup (each request)
//	schild.db ----+                    ^
//	                                   |
//	DynDNS names --> system resolver --+
//
// # Implementation details
//
//   - Another process, such as `schild allow`, can store an entry at any time, so the
//     service looks for changes in schild.db every 2 s.
//   - Reload skips an invalid entry and logs it. When the entries cannot be read, those
//     before stay in force. It also ends running blocks of addresses of the operator.
//   - The system resolver is asked every 5 min, never by a request. A name it cannot
//     resolve keeps the addresses it had.
package allowlist

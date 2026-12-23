// Package impl keeps the own addresses in memory, for the gate to ask at each request:
//
//	config -------+
//	              +--> Reload --> AllowlistState <-- Allowed (each request)
//	schild.db ----+                    ^
//	                                   |
//	DynDNS names --> system resolver --+
//
// AllowlistState outlives a reload of the config. A request reads it without a lock.
//
//   - schild.db: the dashboard, a portal and `schild allow` store their entries there.
//     Another process can do so at any time, so the service looks for changes every 2 s
//   - Reload: an invalid entry is logged and skipped. When the entries cannot be read, those
//     before stay in force. It also ends running blocks of addresses of the operator
//   - system resolver: asked every 5 min, never by a request. A name it cannot resolve keeps
//     the addresses it had
package impl

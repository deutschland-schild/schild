// Package impl is the traffic and server monitoring of the gateway (FEAT-11,
// FEAT-13), behind the module schild.monitoring: exact counters of every request
// that reaches the schild handler, host samples from /proc and /sys every
// 10 s, three fixed rings in <storage.path>/metrics.db, health hints, and the
// read handlers of the dashboard tag `monitoring` (also served by the agent
// API). Aggregates only: no IP address, client key, keyed hash or sketch is
// ever written or returned.
//
// Request path (Record): no allocation for a request whose path, ASN,
// referrer and rules are already in the per-second top tables; nothing
// blocks on the aggregation or on metrics.db.
package impl

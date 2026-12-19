// Package monitoring is the traffic and server monitoring of `schild run`
// (MVP-21, DECISIONS D33): exact counters of every request that reaches the
// schild handler, host samples from /proc and /sys every 10 s, three fixed
// rings in <storage.path>/metrics.db, health hints, and the read handlers of
// the dashboard tag `monitoring` (also served by the agent API).
//
// Aggregates only: no IP address, client key, keyed hash or sketch is ever
// written or returned. Record allocates nothing on the common request and
// never blocks on the aggregation or on metrics.db.
package monitoring

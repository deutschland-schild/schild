// Package monitoring shows what happens on a gateway and how its server is doing.
//
// # Problem
//
// An operator wants to see whether the websites are fine, and what is wrong when they are not:
//
//   - requests now and over time (e.g. forwarded, stopped, answered by the app too late)
//   - who asks for what (e.g. path, country, network, browser, bot)
//   - the server (e.g. CPU, memory, disks, network)
//   - hints when something needs attention (e.g. a disk that is full soon)
//   - single requests of the last hours or days (package reqring)
//
// The numbers are sums: no IP address and no key of a client is in them. In a group of
// gateways they are there for each node and for all together.
//
// # API
//
// The API of this package is unstable: it can change in any release (RFC-0153).
//
// The hot path tells the module what became of each request (internal/for_hot_path.go). Others can
// use:
//
//   - Monitor, NodeView: read the numbers, as the APIs do
//   - RequestObserver: get each request that was served
//   - StorageBounds: how much the monitoring may store. The disk budget asks the module,
//     and its factory (PlansStorage) before a gateway runs
//   - Settings: whether it is on, and how long it keeps what
//   - ProvidesOperatingSystemSource: a module that looks at the server itself says what system it
//     has. The monitoring asks it, because it often runs in a container
//   - in a group of gateways every one has the numbers and the single requests of all
//
// # Implementation idea
//
// Every request is counted, the server is measured, and both are stored in metrics.db:
//
//	request --> recorder --> trafficAccumulator --+
//	               |          (every second)      |
//	               |                              +--> Monitor --> ringStore --> NodeView --> answers
//	               |                              |                (metrics.db)
//	               |         host_sampler --------+                    ^
//	               |          (every 10 s)                             |
//	               |                                        buckets of the other nodes
//	               +--> request_ring --> RequestObserver
//	                    (single requests)
//
// # Implementation details
//
//   - recorder: runs while the request is served. It waits for no disk, and allocates
//     nothing for a path, network, referrer and rule it counted in this second before.
//   - host_sampler: reads /proc and /sys. What it cannot read is missing in the answer,
//     with the reason.
//   - Monitor: makes buckets of 10 s, 1 min and 10 min, keeps the last minutes in memory
//     and evaluates the hints.
//   - ringStore: has a fixed number of slots for each size of bucket, the oldest one is
//     overwritten. When a write fails, the bucket is missing and a hint says so.
//   - NodeView: adds up the nodes of a group. It asks request_ring for what the sums
//     cannot answer, such as two filters at once.
//   - No IP address, key of a client or sketch of them is written to metrics.db or returned.
package monitoring

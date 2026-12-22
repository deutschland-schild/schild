// Package impl counts every request, measures the server and stores both in metrics.db:
//
//		request --> recorder --> trafficAccumulator --+
//		               |          (every second)      |
//		               |                              +--> Monitor --> ringStore --> NodeView --> answers
//		               |                              |                (metrics.db)
//		               |         hostSampler ---------+                    ^
//		               |          (every 10 s)                             |
//		               |                                        buckets of the other nodes
//		               +--> request_ring --> RequestObserver
//		                    (single requests)
//
//	  - recorder: runs while the request is served. It waits for no disk, and allocates
//	    nothing for a path, network, referrer and rule it counted in this second before
//	  - hostSampler: reads /proc and /sys. What it cannot read is missing in the answer,
//	    with the reason
//	  - Monitor: makes buckets of 10 s, 1 min and 10 min, keeps the last minutes in memory
//	    and evaluates the hints
//	  - ringStore: has a fixed number of slots for each size of bucket, the oldest one is
//	    overwritten. When a write fails, the bucket is missing and a hint says so
//	  - NodeView: adds up the nodes of a group. It asks request_ring for what the sums
//	    cannot answer, such as two filters at once
//
// No IP address, key of a client or sketch of them is written to metrics.db or returned.
package impl

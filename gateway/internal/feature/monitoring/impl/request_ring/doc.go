// Package request_ring keeps the single requests of the last hours or days in files below
// <storage.path>/requests:
//
//		Add --> queue --> writer --> memoryRing (last minutes)
//		                    |            |
//		                    |            v incident or alert
//		                    |        pinned segment ---+
//		                    |                          +--> compressed segments --> queries
//		                    +------> sampled segment --+
//
//	  - Add: runs while the request is served and never waits. When the queue is full, the
//	    request is dropped and counted
//	  - writer: one goroutine. It adds the key of the visitor, takes personal data out of the
//	    path and writes a new segment every 10 min
//	  - sampled segment: has every request until a wave of them would push out the
//	    history. Then it keeps some of the visitors, with all their requests
//	  - pinned segment: has all requests of a visitor from 5 min before to 5 min after an
//	    incident or alert
//	  - compressed segments: the oldest are deleted after keep_hours or above max_size_mb
//
// A record has the address and the user agent, but no query string, no cookie and no full
// referrer (contract/requests). The key of a visitor is an HMAC. Its secret is only in
// memory and is replaced at 00:00 UTC and at every start.
//
// In a group each node numbers the requests it serves, and the others ask for what came
// after the last one they have (servedLog).
package request_ring

// Package request_ring is the request ring (contracts v0.5, FEAT-11, FEAT-07): single
// requests of the last keep_hours (at most 30 days, FEAT-11) in append-only 10 min
// segment files below <storage.path>/requests, for drill-down, combined
// filters, "Kontext" around incidents and the bot overview.
//
// What a record holds and what never reaches the disk is fixed by the
// contract (contract/requests): the client address and the user agent (FEAT-11,
// FEAT-11), no query string, no cookie, no full referrer. The writer goroutine
// adds the daily visitor key (HMAC with a random key held in memory only and
// replaced at 00:00 UTC and at every start). The address stays on this
// gateway.
//
// The request path builds an Entry on its stack and hands it to Add, a
// non-blocking channel send: a full channel drops the record and counts it.
// Everything else (visitor key, dictionaries, sampling, files, pins) runs in
// the writer goroutine.
package request_ring

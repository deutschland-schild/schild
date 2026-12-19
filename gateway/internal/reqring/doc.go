// Package reqring is the request ring (MVP-22): single requests of the last
// keep_hours in append-only 10 min segment files below
// <storage.path>/requests, for drill-down, combined filters, "Kontext" around
// incidents and the bot overview.
//
// The request path builds an Entry on its stack and hands it to Add, a
// non-blocking send; a full channel drops the record and counts it. Visitor
// keys, dictionaries, files and pins run in the writer goroutine. What a
// record holds and what never reaches the disk is fixed by contract/requests.
package reqring

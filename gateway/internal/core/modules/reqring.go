package modules

import (
	"net/netip"
	"time"
)

// What the request ring of the monitoring and the modules that follow it know
// of each other.

// RequestObserver is a service that gets the requests this gateway served, never
// those of the other gateways of a group. Without the request ring
// (monitoring.requests) it gets none. Which instance gets a request in a reload
// is as for EventLogObserver.
type RequestObserver interface {
	// ObservesRequests is asked once per config, before Start. After false the
	// module gets none, and they cost nothing.
	ObservesRequests() bool
	// OnRequestServed is called while the request is served. It must not wait, and
	// must not change r.Rules.
	OnRequestServed(r ServedRequest)
}

// ServedRequest is a finished request as the visitor sent it: whoever stores it
// or sends it on takes personal data out of Host, RawPath and UA first.
type ServedRequest struct {
	Time     time.Time
	Client   netip.Addr
	Site     string // website id, "" for none
	Host     string
	RawPath  string // escaped, without the query
	UA       string
	Method   string // "OTHER" for a rare one
	Status   int
	Outcome  string // contract/requests, "passed"
	Score    int
	Rules    []string
	EventID  string // the event written for it, "" for none
	Country  string // "" when unknown
	ASN      uint32
	BytesOut uint32
}

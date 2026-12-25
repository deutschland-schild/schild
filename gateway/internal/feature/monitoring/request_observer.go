package monitoring

import (
	"net/netip"
	"time"
)

// RequestObserver is a service that gets the requests this gateway served, never
// those of the other gateways of a group. Without the request ring
// (monitoring.requests) it gets none.
//
// During a reload every request goes to one instance: to the old one until the new
// config takes over, then to the new one, even before its Start. No request comes
// after Stop while the gateway runs on. The slot of such a service is
// modules.StopSlotListeners: a reload does not wait until it has sent what is left.
type RequestObserver interface {
	// ObservesRequests gives the same answer for the whole config. After false the
	// service gets none, and they cost nothing.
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

package modules

import (
	"net/http"
	"net/netip"
	"time"
)

// What the gate and the modules that answer requests themselves know of each
// other.

// Guard is a module that can answer a request itself, before anything else
// looks at it: the access lock with its login form and its pages.
type Guard interface {
	// Guard returns how the module answers r, or nil when r goes on. It may
	// take from r what the website must not see.
	Guard(r *http.Request, q GuardRequest) *GuardAnswer
}

// GuardRequest is what the gate knows of a request at that point.
type GuardRequest struct {
	Website string
	Client  netip.Addr
	// Own: the client is one of the own IPs of the operator or of the website.
	Own  bool
	Time time.Time
}

// GuardAnswer is how a module answers a request.
type GuardAnswer struct {
	// Source names the answer in the log and in the monitoring: "access:login".
	Source string
	// Endpoint: the module serves an address of its own, like a login form.
	// Write reads the body, and the request counts as passed. Otherwise the
	// request counts as blocked, and the gate takes care of the body.
	Endpoint bool
	// Write writes the answer and returns its status.
	Write func(w http.ResponseWriter, r *http.Request) int
}

// Geo is the module that knows the country and the network of an address.
type Geo interface {
	// Lookup is asked for every request: it must not wait, and asks no third
	// party (ADR-0003).
	Lookup(addr netip.Addr) GeoInfo
}

// GeoInfo is what is known of an address (events.Geo without the JSON tags).
type GeoInfo struct {
	Country  string
	City     string
	ASN      uint32
	ASOrg    string
	NetClass string
}

// UnknownGeo is an address nothing is known of. Without the module it is every
// address.
var UnknownGeo = GeoInfo{Country: "ZZ", NetClass: "unknown"}

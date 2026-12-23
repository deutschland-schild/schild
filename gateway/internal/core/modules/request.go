package modules

import (
	"net/http"
	"net/netip"
	"time"
)

// What the gate and the modules say to each other about a request.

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

// Refusal is how a module stops a request. The gate does the rest: the body,
// the log, the counters.
type Refusal struct {
	// Reason names the cause as a source of the decision:
	// "behaviour:login_bruteforce", "ratelimit:contact".
	Reason string
	// Incident is the number on the page, "" for none.
	Incident string
	// Write writes the page and returns its status.
	Write func(w http.ResponseWriter, r *http.Request) int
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

package modules

import (
	"net/http"
	"net/netip"
	"time"

	"github.com/deutschland-schild/schild/gateway/internal/feature/monitoring"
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

// CrawlerControl is a module with a crawler policy for each website. The gate
// asks it which rule matches, and decides itself what follows from that.
type CrawlerControl interface {
	// CrawlerPolicy returns the policy of a website, nil when it blocks
	// nothing.
	CrawlerPolicy(website string) CrawlerPolicy
}

// CrawlerPolicy is the policy of one website. The gate calls it for each
// request: it takes no lock and allocates nothing.
type CrawlerPolicy interface {
	// Match names the rule that blocks a crawler, as the sources of a decision
	// have it ("crawler:bot"); nil when it may pass. bot is its id in the bot
	// catalogue (BotMatcher); by the
	// address of the client the policy tells who only pretends to be it. The
	// slice belongs to the module: do not change it.
	Match(bot uint16, client netip.Addr) (sources []string)
	// Count counts a request with a match: blocked, or passed because schild
	// only observes or knows the address.
	Count(bot uint16, blocked bool)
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

// CountsRequests is the module that counts the requests (FEAT-11). In a reload
// the instance of the config before counts its last ones: none is lost and none
// counts twice.
type CountsRequests interface {
	// Record is told of every finished request, once. It never waits for a disk
	// and keeps nothing of q.
	Record(q monitoring.Request)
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

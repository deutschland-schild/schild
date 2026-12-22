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

// HumanCheck is the module that checks that a browser asks, and not a program
// (FEAT-08). The gate asks it at two moments of a request. An answer names its
// source as "human_check:...", and the monitoring counts it by that.
type HumanCheck interface {
	// Endpoint returns the answer to a request for an address of the check
	// itself, nil for any other. It comes right after the guards, so that
	// nothing else stops a visitor who sends the solution.
	Endpoint(r *http.Request, q GuardRequest) *GuardAnswer
	// Challenge returns the page with the check, or nil when r goes on: the
	// website asks for none, the visitor passed one, or the module failed. It
	// comes last, before the WAF. It may take from r what the website must not
	// see.
	Challenge(r *http.Request, q HumanCheckRequest) *GuardAnswer
}

// HumanCheckRequest is what the gate found out about a request until then.
type HumanCheckRequest struct {
	GuardRequest
	// GoodBot: a bot of a wanted kind, such as a search engine, whose address
	// is verified.
	GoodBot bool
	// SharedScenarioHit: a scenario or a rate limit hit, and many visitors
	// share the address.
	SharedScenarioHit bool
	// AggressiveCrawlHit: the scenario aggressive_crawl hit.
	AggressiveCrawlHit bool
	// DistributedWave: the request belongs to a distributed attack that runs.
	DistributedWave bool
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

// The levels of an own address.
const (
	AllowNoBlock   = "no_block"   // checked and recorded, never blocked
	AllowBypassWAF = "bypass_waf" // not checked at all
)

// Allowlist is the module that knows the own addresses of the operator and of
// the websites. Without it no address is an own one.
type Allowlist interface {
	// Allowed returns the level of addr for a request to website, "" when it is
	// no own address. ofWebsite: it is one of the website alone, not of the
	// operator. Without a website only those of the operator count. The gate
	// asks for every request.
	Allowed(addr netip.Addr, website string, now time.Time) (level string, ofWebsite bool)
	// Overlaps reports whether an own address lies in p.
	Overlaps(p netip.Prefix, now time.Time) bool
}

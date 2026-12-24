package monitoring

import (
	"net/http"
	"net/netip"
	"time"
)

// Class is what schild did with a request (disjoint, spec FEAT-11 counting).
type Class uint8

const (
	Forwarded Class = iota
	BlockedWAF
	BlockedBehaviour
	RateLimited
	RejectedLimit
	Challenged
	FailTimeout
	FailBusy
	FailNotReady
	FailPanic
	FailBodyBusy // ADR-0003: refused by the body limits with a 503
	// BlockedCrawler (FEAT-07): 403 from the crawler policy of the website.
	BlockedCrawler
)

// Request is one finished request as the gate saw it. It goes to the monitoring
// by value: a pointer handed to an interface would put it on the heap for each
// request. Nothing keeps R.
type Request struct {
	R *http.Request
	// Website is that of the site block Caddy chose, "" for none.
	Website    string
	Class      Class
	WouldBlock bool // forwarded, a stricter mode would have blocked it (WAF)
	WouldRL    bool // forwarded, an enforced rate limit would have answered 429
	Detection  bool // the WAF reached its blocking decision
	// WaitingPage: a FailBusy, FailTimeout or FailBodyBusy request answered with the
	// waiting page (FEAT-03 overlay, TrafficCounters.waiting_page_shown).
	WaitingPage bool
	Status      int
	// Upstream: 1 the proxy got no response (refused, reset, 502), 2 the
	// backend answered too late (504); 0 otherwise.
	Upstream    uint8
	BytesIn     int64
	BytesOut    int64
	Total       time.Duration
	UpstreamDur time.Duration
	Timed       bool // false for 101 upgrades and event streams
	// Rechecked: schild evaluated the request more than once; it still
	// counts once (FEAT-11, FEAT-13 amendment, TrafficCounters.rechecked).
	Rechecked bool
	Client    netip.Addr
	Country   string
	ASN       uint32
	ASOrg     string
	NetClass  string
	Rules     []string // rule ids of a detection
	// request ring (FEAT-11): the event written for the request (""
	// none), the CRS anomaly score, up to 3 matched rule ids (highest
	// severity first, also below the threshold), why a would_block was
	// passed, and whether the visitor's context is to be pinned (an
	// incident or an alert).
	EventID    string
	Score      int
	RingRules  [3]string
	NRingRules uint8
	WBReason   string
	Pin        bool
	Start      time.Time // request start (record time)
	// Crawler (FEAT-07): the crawler policy of the website alone decided the
	// outcome (blocked_crawler, or a would_block while observing or for an
	// allowlisted address that no WAF rule shares). Marked in the request
	// ring, where such a would_block is no alert.
	Crawler bool
}

// Upstream error kinds of Request.Upstream; 0 is no error.
const (
	UpstreamError uint8 = iota + 1
	UpstreamTimeout
)

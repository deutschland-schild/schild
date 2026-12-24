package reqring

import (
	"net/netip"

	"github.com/deutschland-schild/schild/contract/events"
	cr "github.com/deutschland-schild/schild/contract/requests"
)

// RequestEntry is one finished request as the request path hands it over. Strings
// reference memory the request already owns (no copies); the writer keeps
// none of them beyond the record it writes.
type RequestEntry struct {
	T        int64 // request start, unix ms
	Client   netip.Addr
	Site     string // website id ("" none)
	Host     string // Host header as sent (normalised by the writer)
	RawPath  string // escaped path without query (the record's real path, FEAT-11, and robots.txt checks)
	Template string // path template (pathtpl)
	Referrer string // ReferrerKey
	UA       string // User-Agent as sent (FEAT-11)
	EventID  string // the event written for this request ("" none)
	Rules    [cr.MaxRules]string
	NRules   uint8
	Score    uint16
	Status   uint16
	BytesOut uint32
	ASN      uint32
	Country  [2]byte // upper-case ISO code, zero = ZZ
	Method   uint8   // index into Methods
	Outcome  uint8   // index into cr.Outcomes
	WBReason uint8   // 0 none, else 1 + index into events.WouldBlockReasons
	NetClass uint8   // index into NetClasses
	UAClass  uint8   // index into cm.UAClasses
	Browser  uint8   // index into cm.BrowserFamilies
	OS       uint8   // index into cm.OSFamilies
	Device   uint8   // index into cm.DeviceClasses
	BotCat   uint8   // index into cm.BotCategories
	Verif    uint8   // 0 no bot, else 1 + index into contract/bots.Verifications
	Bot      uint16  // catalogue bot id (0 none)
	Dur      uint8   // latency bucket (exp1.25-0.05ms)
	PageView bool
	// Crawler (FEAT-07): the crawler policy of the website alone decided the
	// outcome (blocked_crawler, or a would_block no WAF rule shares).
	Crawler bool
	// Pin asks the writer to keep the visitor's requests from 5 min before
	// to 5 min after this one unsampled (an incident or an alert).
	Pin bool
	// Seq is the number of a request this node served itself as a node of a
	// group (monitoring.SharedRequestRing): set when it is written, kept in the record on disk, so the other
	// nodes can ask for what came after their cursor also from the segments
	// . 0: a single gateway, or a request another node served.
	Seq uint64
}

// Methods in the order of the monitoring method breakdown ("OTHER" last).
var Methods = []string{"GET", "HEAD", "POST", "PUT", "DELETE", "PATCH", "OPTIONS", "CONNECT", "TRACE", "OTHER"}

// NetClasses in the order of common.schema.json netClass (the monitoring
// net class breakdown).
var NetClasses = []string{"residential", "mobile", "cgnat", "hosting", "business", "education", "government", "tor", "vpn", "proxy", "unknown"}

// Outcome indices (cr.Outcomes order).
const (
	OutcomePassed uint8 = iota
	OutcomeWouldBlock
	OutcomeBlockedWAF
	OutcomeBlockedBehaviour
	OutcomeRateLimited
	OutcomeRejectedLimit
	OutcomeFailClosed
	OutcomeBlockedCrawler // FEAT-07
)

// Verification indices of RequestEntry.Verif (1 + contract order).
const (
	VerificationNone uint8 = iota
	VerificationVerified
	VerificationClaimed
	VerificationMismatch
	VerificationUnknownStale
)

// WouldBlockReasonIndex returns the RequestEntry.WBReason of a would_block reason.
func WouldBlockReasonIndex(s string) uint8 {
	for i, r := range events.WouldBlockReasons {
		if r == s {
			return uint8(i + 1)
		}
	}
	return 0
}

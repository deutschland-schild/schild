package behaviour_engine

import (
	"net/netip"
	"time"

	"github.com/deutschland-schild/schild/contract/decisions"
	"github.com/deutschland-schild/schild/contract/events"
)

// The kinds of a fingerprint: from a trusted TLS terminator, or from the set of headers.
const (
	FingerprintJA4     = "ja4"
	FingerprintHeaders = "headers"
)

// ShapeSource is the source of a decision against the shape of a request.
var ShapeSource = decisions.DistributedShape

// Request is a request as the module judges it. It has nothing of the body.
type Request struct {
	Time        time.Time
	Client      events.Client // full IP and geo (local only)
	IP          netip.Addr
	Allowlisted bool
	// WebsiteAllowlisted marks an address matched by a website-scoped own IP
	// (contracts/website-scope.md). It exempts from automatic blocks, rate
	// limits, and website blocks, but operator/agent manual blocks still take
	// precedence over it.
	WebsiteAllowlisted bool
	// TrustedProxy marks a client address that is itself a configured trusted
	// proxy (e.g. after attribution fell back to the TCP peer): never blocked
	// or rate-limited, so a malformed forwarding header cannot lock out every
	// visitor behind the proxy.
	TrustedProxy bool
	// BotImpersonator reports that bot verification proved the client's IP
	// does not belong to the bot named in User-Agent (schild.bots).
	BotImpersonator bool
	Method          string
	Host            string
	Path            string
	RawQuery        string
	UserAgent       string
	// FEAT-06: client stack fingerprint (local id), whether it is a strong
	// one (JA4 from a trusted terminator), stage-0 inconsistency and the
	// names (never values) of the cookies the request sends.
	Fingerprint  string
	FPKind       string
	StrongFP     bool
	Inconsistent bool
	CookieNames  []string
	// Released are the clients the operator excepted from a source
	// ("behaviour", "behaviour:<scenario>", "ratelimit", "ratelimit:<id>").
	Released ReleasedClients
	// Received is Time before the request; Time moves to its end for Observe. A
	// release counts from here. Zero: Time.
	Received time.Time

	// Login is what ResolveLogin found with the body at hand, for the module alone.
	// LoginResolved tells that it ran.
	Login         any
	LoginResolved bool
}

// ReleasedClients says which clients the operator released.
type ReleasedClients interface {
	Has(client netip.Addr, source decisions.Source, now time.Time) bool
}

// Outcome is what happened after the request.
type Outcome struct {
	Forwarded bool // the app answered (not stopped by schild)
	Response  Response
	// UserHash is the keyed hash of the login user name (HasUser), taken
	// from the body by the stage; the name itself is never kept.
	UserHash uint64
	HasUser  bool
	// WAFRules are the distinct rule ids that matched with blocking intent
	// (CRS with points, local rules, CrowdSec Hub rules that blocked).
	WAFRules []int
	// Shape is the request_sig of a request with blocking-intent WAF
	// matches and ShapeRules its rules (FEAT-06 shape_wave).
	Shape      string
	ShapeRules []int
}

// RateLimitHit is a request over a rate limit, or over a limit a wave put on its
// route. The zero value is none.
type RateLimitHit struct {
	LimitID    string
	RetryAfter time.Duration
	// WaveID names the wave (FEAT-06) whose route_tighten answered.
	WaveID string
	// Observed: the limit was exceeded but not enforced (mode observe, gateway
	// observe, learning or an exemption). It is not named then; the request goes
	// on and counts as would_rate_limit (FEAT-11).
	Observed bool
}

// Stops reports whether the request is answered with 429.
func (h RateLimitHit) Stops() bool { return h.LimitID != "" }

// Response is what the scenarios may look at in an answer of the app:
// status, the redirect target and the names (never values) of cookies set.
type Response struct {
	Status      int
	Location    string
	CookieNames []string
}

// Form is what the stage knows of the form fields in a request body, once
// the body is buffered.
type Form struct {
	// Fields are the urlencoded fields ("" for a request without body).
	Fields string
	// Opaque: the body may carry fields that Fields does not show (multipart,
	// another or an unclear content type, more than the stage reads).
	Opaque bool
}

// RetryAfterSeconds rounds up to whole seconds (at least 1).
func RetryAfterSeconds(d time.Duration) int {
	s := int((d + time.Second - 1) / time.Second)
	return min(max(s, 1), 86400)
}

// excepted: the operator released the client of r from src.
func excepted(r *Request, src decisions.Source) bool {
	if r.Released == nil {
		return false
	}
	at := r.Received
	if at.IsZero() {
		at = r.Time
	}
	return r.Released.Has(r.IP, src, at)
}

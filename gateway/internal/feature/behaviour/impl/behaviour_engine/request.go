package behaviour_engine

import (
	"net/netip"
	"time"

	"github.com/deutschland-schild/schild/contract/events"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
)

// Request is what the gate knows about a request before it is forwarded.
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
	// does not belong to the bot named in User-Agent (modules.BotMismatch).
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
	Released modules.ReleasedClients
	// Received is Time before the request; Time moves to its end for Observe. A
	// release counts from here. Zero: Time.
	Received time.Time

	// login is the login route of the request as ResolveLogin found it with
	// the body at hand; resolved tells that it ran.
	login    *loginRoute
	resolved bool
}

// Outcome is what happened after the request.
type Outcome struct {
	Forwarded bool // the app answered (not stopped by schild)
	Response  Response
	// UserHash is the keyed hash of the login user name (HasUser), taken
	// from the body by the gate; the name itself is never kept.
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

func (r *Request) except(src string) bool {
	if r.Released == nil {
		return false
	}
	at := r.Received
	if at.IsZero() {
		at = r.Time
	}
	return r.Released.Has(r.IP, src, at)
}

// Stops reports whether the request is answered with 429.
func (h RateLimitHit) Stops() bool { return h.LimitID != "" }

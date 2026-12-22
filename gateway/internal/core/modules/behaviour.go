package modules

import (
	"context"
	"io"
	"net/http"
	"net/netip"
	"time"

	"github.com/deutschland-schild/schild/contract/config"
	"github.com/deutschland-schild/schild/gateway/internal/core/store"
)

// What the gate and the app know of the module with the behaviour rules, the rate
// limits and the blocks of clients (FEAT-04 to FEAT-06). What other features ask
// it lies in feature/behaviour.
//
// The gate meets it three times in a request: before the WAF, when the body is
// read, and when the request is over. What the module has to remember between
// these lies in the WatchedRequest, not in the gate.

// Behaviour is the module as the gate asks it.
type Behaviour interface {
	// Check looks for a block of the client and takes the request into the rate
	// limits. Without a Refusal the request goes on, and the module wants to
	// hear of it through the WatchedRequest. The gate asks only for a client
	// whose address it knows.
	Check(r *http.Request, q BehaviourRequest) (WatchedRequest, *Refusal)
}

// BehaviourRequest is what the gate knows of a request before the WAF.
type BehaviourRequest struct {
	GuardRequest
	// OwnOfWebsite: the client is an own IP of the website alone. Blocks set by
	// hand for the whole gateway still hold for it.
	OwnOfWebsite bool
	// Attribution says where the address comes from (events.Client).
	Attribution string
	Geo         GeoInfo
	// ClientIsProxy: the address is one of the trusted proxies, so a block would
	// lock out everybody behind it. PeerIsProxy: the connection comes from one,
	// so its headers about TLS can be believed.
	ClientIsProxy, PeerIsProxy bool
	// FalseBot: the User-Agent names a bot whose addresses do not include this
	// one.
	FalseBot bool
}

// WatchedRequest is a request that Check let pass.
type WatchedRequest interface {
	// OverObservedLimit: a rate limit is exceeded that only observes.
	OverObservedLimit() bool
	// Inspected is asked when the rules of the WAF let the request pass and
	// before it goes to the website: only now the user name of a login is known.
	Inspected(r *http.Request, found Inspection) *Refusal
	// Done tells how the request ended. The gate does not call it after a
	// Refusal.
	Done(end RequestEnd)
}

// Inspection is what the WAF found in a request.
type Inspection struct {
	// Body opens the body from its start; nil: the request has none.
	Body func() (io.Reader, error)
	// Rules are the rules that matched and count against the client, Params the
	// names of the parameters of such a request.
	Rules  []int
	Params []string
}

// RequestEnd is how a request ended.
type RequestEnd struct {
	Time time.Time
	// Forwarded: the website answered, with this status and these headers.
	Forwarded bool
	Status    int
	Header    http.Header
	// Rules as in Inspection, also of a request that the WAF blocked.
	Rules []int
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

// TakesSettings is a module that prepares the settings instead of reading
// SchildCore.Config at each use.
type TakesSettings interface {
	// UseSettings is called with the settings of the config before the module
	// gets its first request, and after each change in the dashboard. All
	// modules of the config are there to be found by then.
	UseSettings(ctx context.Context, s Settings)
}

// Settings are the settings in force, and what is no part of schild.yaml.
type Settings struct {
	*config.Site
	// DashboardLimits are those of Behaviour.RateLimits made in the dashboard.
	DashboardLimits []config.RateLimit
	// InstalledAt is the first start of the data directory, zero when unknown.
	InstalledAt time.Time
}

// ReleasedClients are the clients the operator released for a time.
type ReleasedClients interface {
	// Has: ip is released from source ("behaviour", "ratelimit:contact").
	Has(ip netip.Addr, source string, now time.Time) bool
	// Any: at least one client is.
	Any() bool
}

// WebsiteBlock is a block of an address or a network for one website. It is
// stored in this form.
type WebsiteBlock struct {
	ID         string    `json:"id"`
	Website    string    `json:"website"`
	IP         string    `json:"ip,omitempty"`
	CIDR       string    `json:"cidr,omitempty"`
	Reason     string    `json:"reason"`
	Since      time.Time `json:"since"`
	Until      time.Time `json:"until"`
	SetBy      string    `json:"set_by"` // integration | dashboard
	TokenID    string    `json:"token_id,omitempty"`
	TokenLabel string    `json:"token_label,omitempty"`
	Actor      string    `json:"actor,omitempty"`
}

// Expired reports whether the block is over at now.
func (b WebsiteBlock) Expired(now time.Time) bool {
	return !b.Until.IsZero() && !now.Before(b.Until)
}

// ForBehaviour is what the gate does for the module. TEMPORARY: until the
// incidents and the releases are a part of the core of their own.
type ForBehaviour struct {
	Released ReleasedClients
	// Incident stores an incident in the background.
	Incident func(*store.Incident)
}

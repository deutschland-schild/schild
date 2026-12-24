package behaviour

import (
	"io"
	"net/http"
	"time"

	"github.com/deutschland-schild/schild/contract/events"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
)

// Behaviour is the module as the gate asks it, three times in a request: before the
// WAF, when the body is read, and when the request is over. What the module has to
// remember between these lies in the WatchedRequest, not in the gate.
type Behaviour interface {
	// Check looks for a block of the client and takes the request into the rate
	// limits. Without a Refusal the request goes on, and the module wants to
	// hear of it through the WatchedRequest. The gate asks only for a client
	// whose address it knows.
	Check(r *http.Request, q BehaviourRequest) (WatchedRequest, *modules.Refusal)
}

// BehaviourRequest is what the gate knows of a request before the WAF.
type BehaviourRequest struct {
	modules.GuardRequest
	// OwnOfWebsite: the client is an own IP of the website alone. Blocks set by
	// hand for the whole gateway still hold for it.
	OwnOfWebsite bool
	// Attribution says where the address comes from (events.Client).
	Attribution string
	Geo         events.Geo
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
	Inspected(r *http.Request, found Inspection) *modules.Refusal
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

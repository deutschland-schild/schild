// Package attribution finds out who sent a request, and for which website.
package attribution

import (
	"net/http"
	"regexp"

	"github.com/deutschland-schild/schild/gateway/internal/feature/hot_path"
	"github.com/deutschland-schild/schild/gateway/internal/lib/clientip"
)

// Attribution enters the client and the website of a request into its RequestFacts.
type Attribution struct {
	// Proxies notices a proxy in front that is not trusted (FEAT-01).
	Proxies ProxyWatch
	// WebsiteOfHost is the website of a request whose site block names none (FEAT-04). nil: it
	// has none.
	WebsiteOfHost func(host string) string
}

// requestIDRe is the events.schema.json request_id format.
var requestIDRe = regexp.MustCompile(`^[A-Za-z0-9-]{8,64}$`)

// EnterClient enters the address of the client, what is known of the proxies in front of it,
// and the id of the request. Start and EventID are there already.
func (a *Attribution) EnterClient(facts *hot_path.RequestFacts, r *http.Request, resolver *clientip.Resolver) {
	client := resolver.Resolve(r)
	a.Proxies.Note(facts.Start, client.Ignored)
	facts.Client, facts.ClientPort, facts.ClientAttribution = client.IP, client.Port, client.Attribution
	facts.ClientIsProxy = resolver.Trusted(client.IP)
	facts.PeerIsProxy = client.Attribution == clientip.TrustedProxy || client.Peer.IsValid() && resolver.Trusted(client.Peer)
	facts.RequestID = facts.EventID
	// A trusted front proxy's request id joins the local event to the proxy's
	// logs (and the test lab's ground truth). Local only.
	if v := r.Header.Get("X-Request-Id"); v != "" && requestIDRe.MatchString(v) && facts.PeerIsProxy {
		facts.RequestID = v
	}
}

// WebsiteOf is the website of a request (FEAT-04): ofRoute, that of the site block Caddy
// chose, and without one that of the Host ("" for none).
func (a *Attribution) WebsiteOf(r *http.Request, ofRoute string) string {
	if ofRoute != "" || a.WebsiteOfHost == nil {
		return ofRoute
	}
	return a.WebsiteOfHost(r.Host)
}

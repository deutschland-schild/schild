package humancheck

import (
	"net/http"

	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
)

// HumanCheck is the module that checks that a browser asks, and not a program
// (FEAT-08). The gate asks it at two moments of a request. An answer names its
// source as "human_check:...", and the monitoring counts it by that.
type HumanCheck interface {
	// Endpoint returns the answer to a request for an address of the check
	// itself, nil for any other. It comes right after the guards, so that
	// nothing else stops a visitor who sends the solution.
	Endpoint(r *http.Request, q modules.GuardRequest) *modules.GuardAnswer
	// Challenge returns the page with the check, or nil when r goes on: the
	// website asks for none, the visitor passed one, or the module failed. It
	// comes last, before the WAF. It may take from r what the website must not
	// see.
	Challenge(r *http.Request, q HumanCheckRequest) *modules.GuardAnswer
}

// HumanCheckRequest is what the gate found out about a request until then.
type HumanCheckRequest struct {
	modules.GuardRequest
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

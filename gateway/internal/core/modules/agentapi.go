package modules

import (
	"context"
	"net/http"
	"net/netip"
	"time"

	contractapi "github.com/deutschland-schild/schild/contract/agentapi"
	"github.com/deutschland-schild/schild/contract/websites"
	"github.com/deutschland-schild/schild/gateway/internal/core/store"
)

// What the agent API and the modules that add to it know of each other, and
// what it needs from features that are no modules yet.

// HasAgentRoutes is a SchildService with routes in the agent API.
type HasAgentRoutes interface {
	AgentRoutes() []AgentRoute
}

// AgentRoute is a route a module adds to the agent API. The agent API checks
// the token, its scope and its limits, and logs the call.
type AgentRoute struct {
	Method string
	// Path is the path below the prefix of the agent API, as a pattern of
	// http.ServeMux.
	Path string
	// Operation is the operation id of contracts/api/gateway-agent.openapi.yaml.
	Operation string
	// Writes: the route changes something. The change gets its origin in the
	// audit log and counts against what one token may write there in an hour. A
	// call that neither writes nor is a GET is refused.
	Writes bool
	// Scope is the one scope a token needs for it. Another token gets the
	// answer 403 with NoScope. Empty, for a GET that does not write: every token
	// that may read. Of a write, auditlog.OriginOf names the token that calls.
	Scope, NoScope string
	Handler        http.HandlerFunc
}

// ForAgentAPI is what the app does for the agent API in place of features that
// are no modules yet: the rule exceptions, the settings of the gate, the pages
// of the dashboard. TEMPORARY (RFC-0153, phase 4), as ForIntegrationAPI.
type ForAgentAPI struct {
	// Mode is the mode the gate runs in.
	Mode func() string
	// EvalLimits are the WAF evaluations at once and how long one waits for its
	// turn.
	EvalLimits func() (maxConcurrent int, queueWait time.Duration)
	// ConfigVersion is the hash of schild.yaml and rules.d as loaded.
	ConfigVersion func() string
	// OwnAddresses returns the test for clients nobody may block: true when the
	// key shares an address with the allowlist, a trusted proxy or this host. It
	// reads the addresses of this host once, so ask one test for many keys.
	OwnAddresses func() func(client netip.Prefix) bool
	// Released: the operator released this client with an exception that runs.
	Released func(client netip.Addr) bool
	// FlushIncidents stores the incidents that ForBehaviour.Incident queued, until
	// ctx ends.
	FlushIncidents func(ctx context.Context)
	Exceptions     AgentExceptions
	Pages          AgentPages
}

// AgentExceptions are the rule exceptions (ADR-0006) as a token of the agent API
// reads and changes them.
type AgentExceptions struct {
	List   func(ctx context.Context) []contractapi.RuleException
	Create func(ctx context.Context, req contractapi.ExceptionRequest, tokenID, label string) (contractapi.RuleException, error)
	// Remove reports false for an unknown key or a rule the exception does
	// not hold. With rules it takes only those out (ADR-0006).
	Remove func(ctx context.Context, key string, rules []string, reason, tokenID, label string) (bool, error)
}

// AgentPages are the answers the agent API shares with the dashboard.
type AgentPages struct {
	Websites      func(now time.Time) websites.List
	Website       func(ctx context.Context, id string, now time.Time) (websites.Detail, bool)
	SitesAffected func(ctx context.Context, ip, site string, t time.Time) *websites.SitesAffected
	// IncidentBlock is the timed block behind an incident, nil for none.
	IncidentBlock func(ctx context.Context, in *store.Incident) *contractapi.IncidentBlock
	// Overview and FalsePositives are encoded as they are.
	Overview       func(ctx context.Context) any
	FalsePositives func(ctx context.Context, site string, from, to time.Time) (any, error)
}

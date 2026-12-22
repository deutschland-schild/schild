package modules

import "net/http"

// What the agent API and the modules that add to it know of each other.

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
	// Scope is the one scope a token needs for it. Another token gets the
	// answer 403 with NoScope. Empty, for a GET only: every token that may
	// read. Of a write, auditlog.OriginOf names the token that calls.
	Scope, NoScope string
	Handler        http.HandlerFunc
}

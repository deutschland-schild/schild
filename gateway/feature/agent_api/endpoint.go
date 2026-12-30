package agent_api

import "net/http"

// ProvidesAgentEndpoints is a module with operations of the agent API.
type ProvidesAgentEndpoints interface {
	AgentEndpoints() []Endpoint
}

// Endpoint is an operation a module adds to the agent API. The API checks the
// token, its scope and its limits before it calls Handler, and logs the call.
type Endpoint struct {
	Method string
	// Path is the path below /agent/v0, as a pattern of http.ServeMux.
	Path string
	// Operation is the operationId of contracts/api/gateway-agent.openapi.yaml.
	Operation string
	// Writes: the route changes something. The change gets its origin in the
	// audit log and counts against what one token may write there in an hour. A
	// call that neither writes nor is a GET is refused.
	Writes bool
	// Scope is the one scope a token needs for it. Another token gets the
	// answer 403 with NoScope. Empty, for a GET that does not write: every token
	// that may read. Of a write, audit_log.OriginOf names the token that calls.
	Scope, NoScope string
	Handler        http.HandlerFunc
}

// Package modules is what the core and its modules know of each other
// (RFC-0153). A module is a feature that a build can leave out; the core
// imports none.
package modules

import "net/http"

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
	// answer 403 with NoScope.
	Scope, NoScope string
	Handler        http.HandlerFunc
}

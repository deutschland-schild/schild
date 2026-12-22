package agentapi

import (
	"testing"

	contractapi "github.com/deutschland-schild/schild/contract/agentapi"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
)

// A route of a module without a scope is for every token that reads, and only
// when it reads itself.
func TestMayCall(t *testing.T) {
	read, write := modules.AgentRoute{Method: "GET"}, modules.AgentRoute{Method: "POST"}
	scoped := modules.AgentRoute{Method: "GET", Scope: contractapi.ScopePortalWrite}
	for _, c := range []struct {
		scope string
		route modules.AgentRoute
		want  bool
	}{
		{contractapi.ScopeAgentRead, read, true},
		{contractapi.ScopeCrawlersWrite, read, true},
		{contractapi.ScopeExportRead, read, false},
		{contractapi.ScopeFirewallSync, read, false},
		{contractapi.ScopeCrawlersWrite, write, false},
		{contractapi.ScopeAgentRead, scoped, false},
		{contractapi.ScopePortalWrite, scoped, true},
	} {
		if got := mayCall(c.scope, c.route); got != c.want {
			t.Errorf("%s, %s with scope %q: %v, want %v", c.scope, c.route.Method, c.route.Scope, got, c.want)
		}
	}
}

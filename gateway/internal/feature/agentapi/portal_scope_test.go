//go:build !release

package agentapi_test

import (
	"strings"
	"testing"

	contractapi "github.com/deutschland-schild/schild/contract/agentapi"
)

// Only a token of the scope portal:write reaches the routes of the portal
// keys; a token that may read or write something else is refused by name.
func TestPortalKeyRoutesNeedTheirScope(t *testing.T) {
	a := auditAgent(t, "")
	calls := []struct{ method, path, body string }{
		{"GET", "/agent/v0/portal-keys", ""},
		{"PUT", "/agent/v0/portal-keys/k/websites/" + auditSite, `{"capabilities":[]}`},
		{"DELETE", "/agent/v0/portal-keys/k/websites/" + auditSite, ""},
		{"PUT", "/agent/v0/portal-keys/data-from/" + auditSite, `{"from":"now"}`},
	}
	for _, scope := range []string{contractapi.ScopeAgentRead, contractapi.ScopeRulesWrite, contractapi.ScopeExceptionsWrite} {
		tok := a.token(scope, "other "+scope)
		for _, c := range calls {
			w := a.do(c.method, c.path, tok, "application/json", c.body)
			if w.Code != 403 || !strings.Contains(w.Body.String(), `"`+contractapi.CodeScopeRequired+`"`) || !strings.Contains(w.Body.String(), "--scope portal:write") {
				t.Errorf("%s %s with %s: %d %s", c.method, c.path, scope, w.Code, w.Body)
			}
		}
	}
	for _, c := range calls {
		if w := a.do(c.method, c.path, "", "application/json", c.body); w.Code != 401 {
			t.Errorf("%s %s without a token: %d %s", c.method, c.path, w.Code, w.Body)
		}
	}
}

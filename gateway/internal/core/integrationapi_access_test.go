//go:build !release

package core_test

import (
	"context"
	"fmt"
	"strings"
	"testing"

	contract "github.com/deutschland-schild/schild/contract/integration"
	"github.com/deutschland-schild/schild/gateway/internal/apptest"
	"github.com/deutschland-schild/schild/gateway/internal/feature/audit_log"
)

// TestIntegrationAPIGuardsModuleRoutes: the integration API guards an
// operation a module brings like one of its own. A session without the
// capability is refused, a change counts against the budget, and the audit log
// names the action of each, refused or done.
func TestIntegrationAPIGuardsModuleRoutes(t *testing.T) {
	addr := apptest.FreeAddr(t)
	h := apptest.New(t, apptest.Options{Listeners: true, Caddyfile: twoWebsites,
		ModuleSettings: map[string]string{"integrationapi": fmt.Sprintf(`{"enabled": true, "listen": %q, "writes_per_hour": 1}`, addr)}})
	p := &portal{t: t, base: "http://" + addr + contract.Prefix, called: map[string]bool{}}
	key, _ := addPortalKey(t, h, "portal-a", []string{"a.example"}, contract.CapTrafficRead, contract.CapAccessWrite)
	reads := p.session(key, "a.example", "u-anna", contract.CapTrafficRead)
	writes := p.session(key, "a.example", "u-bert", contract.CapAccessWrite)
	lock := map[string]any{"scope": "site", "password": "super-secret-password-123"}

	if code, b := p.do("PUT", "/access", reads, lock); code != 403 || !strings.Contains(b, contract.CodeCapability) {
		t.Errorf("setAccess without the capability: %d %s, want 403", code, b)
	}
	// A body that is not valid takes nothing out of the budget.
	if code, b := p.do("PUT", "/maintenance", writes, map[string]any{"enabled": true, "reason": " "}); code != 400 {
		t.Errorf("setMaintenance with a wrong reason: %d %s, want 400", code, b)
	}
	p.ok("setMaintenance", 200, "PUT", "/maintenance", writes, map[string]any{"enabled": true, "reason": "moving"})
	if code, b := p.do("DELETE", "/access", writes, nil); code != 429 || !strings.Contains(b, contract.CodeWriteBudget) {
		t.Errorf("a second change in the hour: %d %s, want 429", code, b)
	}

	want := map[string]string{
		"access_lock.set integration:setAccess":       "refused",
		"access_lock.remove integration:removeAccess": "refused",
		"maintenance.set integration:setMaintenance":  "done",
	}
	got := map[string]string{}
	h.WaitFor("the audit entries of the three calls", func() bool {
		items, _, err := apptest.AuditLogOf(h.Gateway).List(context.Background(), audit_log.Filter{Way: "integration"}, "", 50)
		if err != nil {
			t.Fatal(err)
		}
		for _, x := range items {
			got[fmt.Sprint(x["action"], " ", x["operation"])] = fmt.Sprint(x["result"])
		}
		return len(got) >= len(want)
	})
	for call, result := range want {
		if got[call] != result {
			t.Errorf("audit log: %s is %q, want %q (all: %v)", call, got[call], result, got)
		}
	}
}

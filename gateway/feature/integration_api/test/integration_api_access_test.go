//go:build !release

package test

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/deutschland-schild/schild/contract/author"
	contract "github.com/deutschland-schild/schild/contract/integration"
	"github.com/deutschland-schild/schild/gateway/feature/audit_log"
	"github.com/deutschland-schild/schild/gateway/internal/apptest"
	"github.com/deutschland-schild/schild/gateway/internal/apptest/api_clients"
)

// TestIntegrationAPIGuardsModuleRoutes: the integration API guards an
// operation a module brings like one of its own. A session without the
// capability is refused, a change counts against the budget, and the audit log
// names the action of each, refused or done.
func TestIntegrationAPIGuardsModuleRoutes(t *testing.T) {
	addr := apptest.FreeAddr(t)
	h := apptest.New(t, apptest.Options{Listeners: true, Caddyfile: apptest.TwoWebsites,
		ModuleSettings: map[string]string{"integration_api": fmt.Sprintf(`{"enabled": true, "listen": %q, "writes_per_hour_per_website": 1}`, addr)}})
	p := &api_clients.Portal{T: t, Base: "http://" + addr + contract.Prefix, Called: map[string]bool{}}
	key, _ := api_clients.AddPortalKey(t, h, "portal-a", []string{"a.example"}, contract.CapTrafficRead, contract.CapAccessWrite)
	reads := p.Session(key, "a.example", "u-anna", contract.CapTrafficRead)
	writes := p.Session(key, "a.example", "u-bert", contract.CapAccessWrite)
	lock := map[string]any{"scope": "site", "password": "super-secret-password-123"}

	if code, b := p.Do("PUT", "/access", reads, lock); code != 403 || !strings.Contains(b, contract.CodeCapability) {
		t.Errorf("setAccess without the capability: %d %s, want 403", code, b)
	}
	// A body that is not valid takes nothing out of the budget.
	if code, b := p.Do("PUT", "/maintenance", writes, map[string]any{"enabled": true, "reason": " "}); code != 400 {
		t.Errorf("setMaintenance with a wrong reason: %d %s, want 400", code, b)
	}
	p.Ok("setMaintenance", 200, "PUT", "/maintenance", writes, map[string]any{"enabled": true, "reason": "moving"})
	if code, b := p.Do("DELETE", "/access", writes, nil); code != 429 || !strings.Contains(b, contract.CodeWriteBudget) {
		t.Errorf("a second change in the hour: %d %s, want 429", code, b)
	}

	want := map[string]string{
		"access_lock.set integration:setAccess":       "refused",
		"access_lock.remove integration:removeAccess": "refused",
		"maintenance.set integration:setMaintenance":  "done",
	}
	got := map[string]string{}
	h.WaitFor("the audit entries of the three calls", func() bool {
		items, _, err := apptest.AuditLogOf(h.Gateway).List(context.Background(), audit_log.Filter{Way: author.Integration}, "", 50)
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

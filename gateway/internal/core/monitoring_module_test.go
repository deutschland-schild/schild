//go:build !release

package core_test

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	contractapi "github.com/deutschland-schild/schild/contract/agentapi"
	"github.com/deutschland-schild/schild/gateway/internal/apptest"
	"github.com/deutschland-schild/schild/gateway/internal/core"
	agentapi "github.com/deutschland-schild/schild/gateway/internal/feature/agentapi/impl"
	"github.com/deutschland-schild/schild/gateway/internal/feature/monitoring"
	"github.com/deutschland-schild/schild/gateway/internal/feature/storage/store"
)

// TestGatewayWithoutMonitoring: a build without the module serves and answers
// what a gateway with monitoring.enabled false answers.
func TestGatewayWithoutMonitoring(t *testing.T) {
	off := map[string]string{"monitoring": `{"enabled": false}`}
	answers := map[string]map[string]string{}
	for name, o := range map[string]apptest.Options{"without the module": {Without: "schild.monitoring"}, "switched off": {ModuleSettings: off}} {
		h := apptest.New(t, o)
		if h.Gateway.Monitor != nil || h.Gateway.Requests != nil {
			t.Fatalf("%s: the gateway counts", name)
		}
		if resp := h.Visit("GET", "/", "203.0.113.9", "", ""); resp.StatusCode != http.StatusOK {
			t.Errorf("%s: a visitor gets %d", name, resp.StatusCode)
		}
		h.Login()
		tok, now := contractapi.NewToken(), time.Now().UTC()
		if err := h.Gateway.Store.AddAgentToken(t.Context(), store.AgentToken{ID: contractapi.TokenID(tok), Hash: contractapi.HashToken(tok), Scope: contractapi.ScopeAgentRead,
			Label: "agent", Created: now, Expires: now.Add(time.Hour)}); err != nil {
			t.Fatal(err)
		}
		got := map[string]string{}
		for path, code := range map[string]string{"/monitoring/now": "monitoring_off", "/monitoring/stream": "monitoring_off", "/monitoring/server": "monitoring_off", "/monitoring/buckets": "monitoring_off",
			"/requests?from=2026-12-01T00:00:00Z&to=2026-12-01T01:00:00Z": "requests_off", "/requests/bots": "requests_off"} {
			status, body := h.API("GET", path, nil)
			r := httptest.NewRequest("GET", "/agent/v0"+path, nil)
			r.Host = agentListen
			r.Header.Set("Authorization", "Bearer "+tok)
			w := httptest.NewRecorder()
			apptest.Module[*agentapi.AgentAPIService](h).Handler(agentListen).ServeHTTP(w, r)
			if status != http.StatusConflict || !strings.Contains(string(body), code) || w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), code) {
				t.Errorf("%s: %s: dashboard %d %s, agent API %d %s, want 409 %s", name, path, status, body, w.Code, w.Body, code)
			}
			got[path] = string(body) + w.Body.String()
		}
		// The pages that show numbers next to other things go on without them.
		for _, path := range []string{"/overview", "/websites", "/websites/default/overview"} {
			if status, body := h.API("GET", path, nil); status != http.StatusOK && status != http.StatusNotFound {
				t.Errorf("%s: %s: %d %s", name, path, status, body)
			}
		}
		answers[name] = got
	}
	for path, a := range answers["switched off"] {
		if b := answers["without the module"][path]; b != a {
			t.Errorf("%s: %s, and with monitoring switched off %s", path, b, a)
		}
	}
}

// budgetSeen notes the storage budget the monitoring gets.
type budgetSeen struct {
	monitoring.Numbers
	got chan monitoring.StorageBudget
}

func (b budgetSeen) SetStorageBudget(s monitoring.StorageBudget) {
	b.Numbers.SetStorageBudget(s)
	b.got <- s
}

// TestMonitoringLearnsOfTheStorage: the limit of schild.db and the storage budget
// are the gateway's to check, and the monitoring shows both as hints.
func TestMonitoringLearnsOfTheStorage(t *testing.T) {
	budget := make(chan monitoring.StorageBudget, 1)
	h := apptest.New(t, apptest.Options{Extra: "retention: {max_size_mb: 10}\n", BeforeLoops: func(gw *core.Gateway) {
		m := gw.MonitorImpl()
		for _, is := range []bool{true, false} {
			// A setting is no event, so the size cap may not delete it.
			big := []byte{}
			if is {
				big = make([]byte, 12<<20)
			}
			if err := gw.Store.Put(t.Context(), "test_big_value", big); err != nil {
				t.Fatal(err)
			}
			gw.Retention.RunOnce(t.Context())
			now := time.Now()
			m.Sample(now)
			if got := m.Snapshot(now).Schild.StoreCapUnreachable; got != is {
				t.Errorf("the monitoring reads %v, want %v", got, is)
			}
		}
		gw.Monitor = budgetSeen{Numbers: m, got: budget}
	}})
	select {
	case got := <-budget:
		if f := h.Gateway.StorageBudget(); got != f.Hint() || got.Path == "" {
			t.Errorf("the monitoring got %+v, the check says %+v", got, f)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("no storage budget after the start")
	}
}

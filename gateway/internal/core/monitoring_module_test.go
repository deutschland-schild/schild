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
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	agentapi "github.com/deutschland-schild/schild/gateway/internal/feature/agentapi/impl"
	storage "github.com/deutschland-schild/schild/gateway/internal/feature/storage/impl"
	"github.com/deutschland-schild/schild/gateway/internal/feature/storage/store"
)

// TestGatewayWithoutMonitoring: a build without the module serves and answers
// what a gateway with monitoring.enabled false answers.
func TestGatewayWithoutMonitoring(t *testing.T) {
	off := map[string]string{"monitoring": `{"enabled": false}`}
	answers := map[string]map[string]string{}
	for name, o := range map[string]apptest.Options{"without the module": {Without: "schild.monitoring"}, "switched off": {ModuleSettings: off}} {
		h := apptest.New(t, o)
		if apptest.NumbersOf(h.Gateway) != nil || apptest.RequestsOf(h.Gateway) != nil {
			t.Fatalf("%s: the gateway counts", name)
		}
		if resp := h.Visit("GET", "/", "203.0.113.9", "", ""); resp.StatusCode != http.StatusOK {
			t.Errorf("%s: a visitor gets %d", name, resp.StatusCode)
		}
		h.Login()
		tok, now := contractapi.NewToken(), time.Now().UTC()
		if err := apptest.DatabaseOf(h.Gateway).AddAgentToken(t.Context(), store.AgentToken{ID: contractapi.TokenID(tok), Hash: contractapi.HashToken(tok), Scope: contractapi.ScopeAgentRead,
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

// TestMonitoringLearnsOfTheStorage: the storage checks the limit of schild.db, and the
// monitoring shows it as a hint.
func TestMonitoringLearnsOfTheStorage(t *testing.T) {
	apptest.New(t, apptest.Options{Extra: "retention: {max_size_mb: 10}\n", BeforeLoops: func(gw *core.Gateway) {
		m := gw.MonitorImpl()
		kept, err := modules.FindRequired[*storage.StorageService](gw.RunningModules())
		if err != nil {
			t.Fatal(err)
		}
		for _, is := range []bool{true, false} {
			// A setting is no event, so the size cap may not delete it.
			big := []byte{}
			if is {
				big = make([]byte, 12<<20)
			}
			if err := apptest.DatabaseOf(gw).Put(t.Context(), "test_big_value", big); err != nil {
				t.Fatal(err)
			}
			kept.CleanUp(t.Context())
			now := time.Now()
			m.Sample(now)
			if got := m.Snapshot(now).Schild.StoreCapUnreachable; got != is {
				t.Errorf("the monitoring reads %v, want %v", got, is)
			}
		}
	}})
}

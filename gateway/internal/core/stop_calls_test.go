//go:build !release

package core_test

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"

	contractapi "github.com/deutschland-schild/schild/contract/agentapi"
	"github.com/deutschland-schild/schild/contract/firewall"
	"github.com/deutschland-schild/schild/contract/integration"
	"github.com/deutschland-schild/schild/contract/rules"
	"github.com/deutschland-schild/schild/gateway/internal/apptest"
	"github.com/deutschland-schild/schild/gateway/internal/apptest/api_clients"
	agentapi "github.com/deutschland-schild/schild/gateway/internal/feature/agentapi/impl"
	"github.com/deutschland-schild/schild/gateway/internal/feature/audit_log"
	"github.com/deutschland-schild/schild/gateway/internal/feature/audit_log/audittest"
	audit_impl "github.com/deutschland-schild/schild/gateway/internal/feature/audit_log/impl"
	dashboard "github.com/deutschland-schild/schild/gateway/internal/feature/dashboard/impl"
	"github.com/deutschland-schild/schild/gateway/internal/feature/storage/store"
	"github.com/deutschland-schild/schild/gateway/internal/feature/waf/ruleset"
)

// heldRepos changes the rule files and does not return before release is closed.
type heldRepos struct {
	ruleset.RuleRepositories
	changed chan struct{}
	release chan struct{}
}

func (r *heldRepos) Reset(context.Context, rules.Repository) error {
	r.changed <- struct{}{}
	<-r.release
	return nil
}

type apiAnswer struct {
	code int
	body string
}

// The audit entry of a change comes after it. A gateway that ends waits for both,
// on every server, and ends what only waits for something new at once.
func TestStopWaitsForRunningCalls(t *testing.T) {
	for _, api := range []string{"dashboard", "agent", "integration"} {
		t.Run(api, func(t *testing.T) { stopDuringCall(t, api) })
	}
}

func stopDuringCall(t *testing.T, api string) {
	portalAddr := apptest.FreeAddr(t)
	h := apptest.New(t, apptest.Options{Listeners: true, Caddyfile: apptest.TwoWebsites,
		ModuleSettings: api_clients.IntegrationAPIOn(portalAddr)})
	browser := api_clients.NewDashClient(t)
	if code, b := browser.Call("POST", h.DashAddr, "/auth/setup", map[string]string{"password": h.Password, "setup_code": h.SetupCode}); code != http.StatusOK {
		t.Fatalf("setup: %d %s", code, b)
	}
	token := api_clients.AddAgentToken(t, h, contractapi.ScopeRulesWrite)
	key, _ := api_clients.AddPortalKey(t, h, "portal-a", []string{"a.example"}, integration.CapTrafficRead)
	held := &heldRepos{changed: make(chan struct{}), release: make(chan struct{})}
	dash, agent := h.Module[*dashboard.DashboardService](), h.Module[*agentapi.AgentAPIService]()
	held.RuleRepositories = dash.RuleRepositories
	dash.RuleRepositories, agent.RuleRepositories = held, held
	waiting := openWaitingCalls(t, h, browser.Http)

	answer := make(chan apiAnswer, 1)
	release := func() { close(held.release) }
	want, operation := http.StatusOK, ""
	switch api {
	case "dashboard":
		operation = "dashboard:resetRuleRepository"
		go func() {
			code, b := browser.Call("POST", h.DashAddr, "/rule-repositories/crowdsec/reset", nil)
			answer <- apiAnswer{code, b}
		}()
		<-held.changed
	case "agent":
		operation = "agent:" + contractapi.OpResetRuleRepository
		go func() {
			code, b := api_clients.CallAgent(t, h.AgentAddr, token, "POST", "/agent/v0/rule-repositories/crowdsec/reset", "")
			answer <- apiAnswer{code, b}
		}()
		<-held.changed
	case "integration": // the call runs until its body is there
		want = http.StatusCreated
		body, rest := io.Pipe()
		req := authorized(t, http.MethodPost, "http://"+portalAddr+integration.Prefix+"/sessions", key, body)
		go func() {
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				answer <- apiAnswer{0, err.Error()}
				return
			}
			defer resp.Body.Close()
			b, _ := io.ReadAll(resp.Body)
			answer <- apiAnswer{resp.StatusCode, string(b)}
		}()
		_, _ = io.WriteString(rest, `{"website":"a.example","actor":"u-anna",`)
		time.Sleep(200 * time.Millisecond) // until the server has it
		release = func() {
			_, _ = fmt.Fprintf(rest, `"capabilities":[%q]}`, integration.CapTrafficRead)
			_ = rest.Close()
		}
	}

	data := filepath.Dir(apptest.DatabaseOf(h.Gateway).Path())
	stopped := make(chan error, 1)
	go func() { stopped <- h.Stop() }()
	for range cap(waiting) {
		select {
		case <-waiting:
		case <-time.After(5 * time.Second):
			t.Fatal("a call that waits for something new holds up the end")
		}
	}
	select {
	case err := <-stopped:
		t.Fatalf("the gateway ended while a call ran: %v", err)
	case <-time.After(500 * time.Millisecond):
	}
	release()
	if a := <-answer; a.code != want {
		t.Errorf("the call got %d %s", a.code, a.body)
	}
	if err := <-stopped; err != nil {
		t.Fatal(err)
	}

	st, err := store.Open(filepath.Join(data, "schild.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if operation != "" {
		if n := auditEntriesOf(t, st, data, operation); n != 1 {
			t.Errorf("%d audit entries of %s, want 1", n, operation)
		}
	}
	if calls, err := st.ListAgentCalls(t.Context(), contractapi.TokenID(token), 10); err != nil || (api == "agent") != (len(calls) == 1) {
		t.Errorf("the call log of the agent: %+v %v", calls, err)
	}
}

// openWaitingCalls opens the calls that wait for something new. The channel gets
// each one that ended.
func openWaitingCalls(t *testing.T, h *apptest.Harness, client *http.Client) <-chan struct{} {
	ended := make(chan struct{}, 3)
	reader, firewallToken := api_clients.AddAgentToken(t, h, contractapi.ScopeAgentRead), api_clients.AddAgentToken(t, h, contractapi.ScopeFirewallSync)
	nothing := fmt.Sprintf(`{"applied":%q,"table":%q,"version":"test"}`, firewall.Revision(nil), firewall.Table)
	opened := make(chan struct{}, 2)
	for _, req := range []*http.Request{
		authorized(t, http.MethodGet, "http://"+h.DashAddr+"/api/v0/events/stream", "", nil),
		authorized(t, http.MethodGet, "http://"+h.AgentAddr+"/agent/v0/events/stream", reader, nil),
		authorized(t, http.MethodPost, "http://"+h.AgentAddr+"/agent/v0/firewall/sync", firewallToken, strings.NewReader(nothing)),
	} {
		go func() {
			defer func() { ended <- struct{}{} }()
			resp, err := client.Do(req)
			if err != nil || resp.StatusCode != http.StatusOK {
				t.Errorf("%s: %v %v", req.URL, resp, err)
				return
			}
			if req.Method == http.MethodGet {
				opened <- struct{}{}
			}
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
		}()
	}
	h.WaitFor("the waiting calls", func() bool {
		_, asked := h.Module[*agentapi.AgentAPIService]().FirewallState()
		return asked && len(opened) == cap(opened)
	})
	return ended
}

func authorized(t *testing.T, method, url, token string, body io.Reader) *http.Request {
	req, err := http.NewRequest(method, url, body)
	if err != nil {
		t.Fatal(err)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	req.Header.Set("Content-Type", "application/json")
	return req
}

// auditEntriesOf counts the entries of operation in the audit log of a gateway
// that has ended.
func auditEntriesOf(t *testing.T, st *store.Store, data, operation string) (n int) {
	t.Helper()
	log, err := audit_impl.OpenRead(t.Context(), st, filepath.Join(data, audit_log.FileName), "test-node")
	if err != nil {
		t.Fatal(err)
	}
	defer log.Close()
	entries, _, err := log.List(t.Context(), audit_log.Filter{}, "", 50)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if audittest.Str(e, "operation") == operation {
			n++
		}
	}
	return n
}

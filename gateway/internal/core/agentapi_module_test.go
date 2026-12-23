//go:build !release

package core_test

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	contractapi "github.com/deutschland-schild/schild/contract/agentapi"
	"github.com/deutschland-schild/schild/contract/firewall"
	"github.com/deutschland-schild/schild/gateway/internal/apptest"
	"github.com/deutschland-schild/schild/gateway/internal/core"
	"github.com/deutschland-schild/schild/gateway/internal/core/store"
	agentapi "github.com/deutschland-schild/schild/gateway/internal/feature/agentapi/impl"
)

const (
	noAgentAPI  = "schild.agentapi"
	agentSwitch = "agent_api_v1"
)

// Without the module a gateway starts only when the agent API is off, by
// schild.yaml or by the switch of the dashboard. The error names what turns it on.
func TestAgentAPIOnWithoutTheModule(t *testing.T) {
	core.Parallel(t)
	h := apptest.New(t, apptest.Options{Without: noAgentAPI, NewFails: true})
	for _, want := range []string{"agent_api.enabled is true", noAgentAPI, "set agent_api.enabled to false"} {
		if !strings.Contains(h.NewErr.Error(), want) {
			t.Errorf("%v does not name %q", h.NewErr, want)
		}
	}
	if strings.Contains(h.NewErr.Error(), "dashboard") {
		t.Errorf("%v names the dashboard, and nobody used its switch", h.NewErr)
	}
	for _, c := range []struct {
		stored, yaml, refused string
	}{
		{stored: `{"enabled":true}`, refused: "the dashboard switched the agent API on"},
		{stored: `{"enabled":true}`, yaml: "agent_api: {enabled: false}\n"}, // the file is final
		{stored: `{"enabled":false}`},
		{stored: `{"user":"admin"}`, refused: "agent_api.enabled is true"}, // a part of the switch of a group says nothing
	} {
		dir := t.TempDir()
		if err := os.MkdirAll(filepath.Join(dir, "data"), 0o700); err != nil {
			t.Fatal(err)
		}
		st, err := store.Open(filepath.Join(dir, "data", "schild.db"))
		if err != nil {
			t.Fatal(err)
		}
		if err := st.Put(t.Context(), agentSwitch, []byte(c.stored)); err != nil {
			t.Fatal(err)
		}
		if err := st.Close(); err != nil {
			t.Fatal(err)
		}
		h := apptest.New(t, apptest.Options{Dir: dir, Without: noAgentAPI, Extra: c.yaml, NewFails: c.refused != ""})
		if c.refused != "" {
			if !strings.Contains(h.NewErr.Error(), c.refused) {
				t.Errorf("%s: %v, want %q", c.stored, h.NewErr, c.refused)
			}
			continue
		}
		// The gateway and its dashboard work, the switch says off and stays there.
		if resp := h.Visit("GET", "/", "203.0.113.9", "", ""); resp.StatusCode != http.StatusOK {
			t.Errorf("%s: a visitor gets %d", c.stored, resp.StatusCode)
		}
		h.Login()
		if code, b := h.API("GET", "/agent-api", nil); code != http.StatusOK || !strings.Contains(string(b), `"enabled":false`) {
			t.Errorf("%s: getAgentAPI %d %s", c.stored, code, b)
		}
		if code, b := h.API("PUT", "/agent-api", map[string]any{"enabled": true}); code < 400 {
			t.Errorf("%s: switched on without the module: %d %s", c.stored, code, b)
		}
		if code, b := h.API("GET", "/blocks", nil); code != http.StatusOK || !strings.Contains(string(b), `"state":"off"`) {
			t.Errorf("%s: listBlocks %d %s", c.stored, code, b)
		}
	}
}

// A reload makes the agent API anew with the settings of the new config, on the
// same port or another. The switch and the limits of a token go on, and a change
// through the old instance moves the new listener.
func TestReloadOfTheAgentAPI(t *testing.T) {
	addr, moved := apptest.FreeAddr(t), apptest.FreeAddr(t)
	section := func(addr string, perMinute int) string {
		return fmt.Sprintf("agent_api: {listen: %q, requests_per_minute: %d}\n", addr, perMinute)
	}
	h := apptest.New(t, apptest.Options{Listeners: true, Extra: section(addr, 3)})
	h.Login()
	reload := func(old, next string) {
		t.Helper()
		path := filepath.Join(h.Dir, "schild.yaml")
		b, err := os.ReadFile(path)
		if err != nil || !strings.Contains(string(b), old) {
			t.Fatalf("%v: the file has no %q", err, old)
		}
		if err := os.WriteFile(path, []byte(strings.Replace(string(b), old, next, 1)), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := h.Reload(); err != nil {
			t.Fatal(err)
		}
		http.DefaultClient.CloseIdleConnections()
	}
	tok := addAgentToken(t, h, contractapi.ScopeAgentRead)
	catalogue := "/agent/v0/monitoring/catalogue"
	for range 3 {
		if code, b := callAgent(t, addr, tok, "GET", catalogue, ""); code != http.StatusOK {
			t.Fatalf("%d %s", code, b)
		}
	}
	before := apptest.Module[*agentapi.AgentAPIService](h)
	reload("agent_api:", "waiting_page: {enabled: false}\nagent_api:")
	after := apptest.Module[*agentapi.AgentAPIService](h)
	if before == after {
		t.Fatal("the reload kept the instance of the config before")
	}
	if code, b := callAgent(t, addr, tok, "GET", catalogue, ""); code != http.StatusTooManyRequests {
		t.Errorf("the fourth call of the minute, after a reload: %d %s, want 429", code, b)
	}

	// A call to the dashboard that began before the reload holds the old instance.
	off := false
	if st, err := before.SetAgentAPI(t.Context(), &off, "admin"); err != nil || st.Enabled || st.Listening {
		t.Fatalf("switched off through the old instance: %+v %v", st, err)
	}
	if code := agentStatus(addr); code != 0 {
		t.Errorf("switched off, and the new listener answers %d", code)
	}
	reload("waiting_page: {enabled: false}", "waiting_page: {enabled: true}")
	if st := agentState(t, h, "GET", nil, 200); st.Enabled || st.Listening || st.Source != "dashboard" {
		t.Errorf("after a reload with the switch off: %+v", st)
	}
	if code := agentStatus(addr); code != 0 {
		t.Errorf("a reload opened the listener: %d", code)
	}
	if st := agentState(t, h, "PUT", map[string]any{"enabled": true}, 200); !st.Listening {
		t.Errorf("switched on again: %+v", st)
	}

	// Its settings come with a reload, the port too.
	reload(section(addr, 3), section(moved, 100))
	if code, b := callAgent(t, moved, tok, "GET", catalogue, ""); code != http.StatusOK {
		t.Errorf("with the higher limit: %d %s", code, b)
	}
	if code := agentStatus(addr); code != 0 {
		t.Errorf("the old address still answers %d", code)
	}
	reload(section(moved, 100), "agent_api: {enabled: false}\n")
	if code := agentStatus(moved); code != 0 {
		t.Errorf("switched off in schild.yaml, and it answers %d", code)
	}
	// Every call is in the log, whichever instance took it.
	h.WaitFor("the call log", func() bool {
		calls, err := h.Gateway.Store.ListAgentCalls(t.Context(), contractapi.TokenID(tok), 50)
		n := 0
		for _, c := range calls {
			n += max(c.Count, 1)
		}
		return err == nil && n >= 5
	})
}

// A reload does not cut a call: `schild firewall run`, which waits for a change,
// gets its answer at once, and a stream ends as if it were over. The next call
// goes to the new instance.
func TestReloadEndsWaitingAgentCalls(t *testing.T) {
	h := apptest.New(t, apptest.Options{Listeners: true})
	stream := addAgentToken(t, h, contractapi.ScopeAgentRead)
	fw := addAgentToken(t, h, contractapi.ScopeFirewallSync)

	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "http://"+h.AgentAddr+"/agent/v0/events/stream", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+stream)
	resp, err := http.DefaultClient.Do(req)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("stream: %v %v", resp, err)
	}
	defer resp.Body.Close()
	streamed := make(chan error, 1)
	go func() {
		sc := bufio.NewScanner(resp.Body)
		for sc.Scan() {
		}
		streamed <- sc.Err()
	}()

	type answer struct {
		code int
		body string
	}
	synced := make(chan answer, 1)
	nothing, _ := json.Marshal(firewall.SyncRequest{Applied: firewall.Revision(nil), Table: firewall.Table, Version: "test"})
	go func() {
		code, b := callAgent(t, h.AgentAddr, fw, "POST", "/agent/v0/firewall/sync", string(nothing))
		synced <- answer{code, b}
	}()
	h.WaitFor("the firewall waits", func() bool {
		_, ok := apptest.Module[*agentapi.AgentAPIService](h).FirewallState()
		return ok
	})
	select {
	case a := <-synced:
		t.Fatalf("the firewall got %+v before the reload", a)
	case err := <-streamed:
		t.Fatalf("the stream ended before the reload: %v", err)
	case <-time.After(300 * time.Millisecond):
	}
	if _, err := h.Reload(); err != nil {
		t.Fatal(err)
	}
	limit, cancel := context.WithTimeout(t.Context(), 5*time.Second) // half of what a cut call gets
	defer cancel()
	select {
	case a := <-synced:
		if a.code != http.StatusOK || !strings.Contains(a.body, firewall.Revision(nil)) {
			t.Errorf("the firewall got %+v", a)
		}
	case <-limit.Done():
		t.Error("the firewall still waits")
	}
	select {
	case err := <-streamed:
		if err != nil {
			t.Errorf("the stream was cut: %v", err)
		}
	case <-limit.Done():
		t.Error("the stream is still open")
	}
	// What the firewall said is there for the dashboard after the reload.
	if last, ok := apptest.Module[*agentapi.AgentAPIService](h).FirewallState(); !ok || last.Version != "test" {
		t.Errorf("the last report after the reload: %+v %v", last, ok)
	}
}

// agentAPIOf is the agent API of a gateway without a harness.
func agentAPIOf(t *testing.T, gw *core.Gateway) *agentapi.AgentAPIService {
	t.Helper()
	for _, m := range gw.RunningModules() {
		if s, ok := m.(*agentapi.AgentAPIService); ok {
			return s
		}
	}
	t.Fatal("the gateway has no agent API")
	return nil
}

func addAgentToken(t *testing.T, h *apptest.Harness, scope string) string {
	t.Helper()
	tok, now := contractapi.NewToken(), time.Now().UTC()
	if err := h.Gateway.Store.AddAgentToken(t.Context(), store.AgentToken{ID: contractapi.TokenID(tok), Hash: contractapi.HashToken(tok), Scope: scope,
		Label: "agent", Created: now, Expires: now.Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	return tok
}

func callAgent(t *testing.T, addr, token, method, path, body string) (int, string) {
	req, err := http.NewRequest(method, "http://"+addr+path, strings.NewReader(body))
	if err != nil {
		t.Error(err)
		return 0, ""
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Error(err)
		return 0, ""
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

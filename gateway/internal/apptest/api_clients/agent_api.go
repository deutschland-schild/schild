//go:build !release

// Package api_clients calls the management APIs of a gateway in a test: the dashboard, the
// agent API and the integration API. TEST ONLY.
package api_clients

import (
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	contractapi "github.com/deutschland-schild/schild/contract/agentapi"
	"github.com/deutschland-schild/schild/gateway/internal/apptest"
	"github.com/deutschland-schild/schild/gateway/internal/core"
	agentapi "github.com/deutschland-schild/schild/gateway/internal/feature/agentapi/impl"
	"github.com/deutschland-schild/schild/gateway/internal/feature/storage/store"
)

// AgentAPIOf is the agent API of a gateway without a harness.
func AgentAPIOf(t *testing.T, gw *core.Gateway) *agentapi.AgentAPIService {
	t.Helper()
	for _, m := range gw.RunningModules() {
		if s, ok := m.(*agentapi.AgentAPIService); ok {
			return s
		}
	}
	t.Fatal("the gateway has no agent API")
	return nil
}

func AddAgentToken(t *testing.T, h *apptest.Harness, scope string) string {
	t.Helper()
	tok, now := contractapi.NewToken(), time.Now().UTC()
	if err := apptest.DatabaseOf(h.Gateway).AddAgentToken(t.Context(), store.AgentToken{ID: contractapi.TokenID(tok), Hash: contractapi.HashToken(tok), Scope: scope,
		Label: "agent", Created: now, Expires: now.Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	return tok
}

func CallAgent(t *testing.T, addr, token, method, path, body string) (int, string) {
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

// AgentAPIOn are the module settings that open the agent API on addr.
func AgentAPIOn(addr string) map[string]string {
	return map[string]string{"agentapi": fmt.Sprintf(`{"listen": %q}`, addr)}
}

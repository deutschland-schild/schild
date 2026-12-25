//go:build !release

package test

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/deutschland-schild/schild/contract/author"
	contract "github.com/deutschland-schild/schild/contract/cluster"
	"github.com/deutschland-schild/schild/gateway/internal/apptest"
	"github.com/deutschland-schild/schild/gateway/internal/apptest/api_clients"
	"github.com/deutschland-schild/schild/gateway/internal/apptest/group_of_gateways"
	"github.com/deutschland-schild/schild/gateway/internal/feature/agentapi"
)

// agentStatus calls the agent API without a token: 401 while it listens,
// 0 when nothing listens.
func agentStatus(addr string) int {
	resp, err := http.Get("http://" + addr + "/agent/v0/status")
	if err != nil {
		return 0
	}
	resp.Body.Close()
	return resp.StatusCode
}

func agentState(t *testing.T, h *apptest.Harness, method string, body any, want int) agentapi.Switch {
	t.Helper()
	code, b := h.API(method, "/agent-api", body)
	if code != want {
		t.Fatalf("%s /agent-api %v: %d %s", method, body, code, b)
	}
	var st agentapi.Switch
	_ = json.Unmarshal(b, &st)
	return st
}

// TestAgentAPISwitch: the agent API is on by default and answers 401 without
// a token; the dashboard closes and opens its listener without a restart, the
// value survives a restart, and a reset gives the switch back to the configuration
// (FEAT-13, ADR-0007).
func TestAgentAPISwitch(t *testing.T) {
	h := apptest.New(t, apptest.Options{Listeners: true})
	h.Login()
	if code := agentStatus(h.AgentAddr); code != 401 {
		t.Fatalf("default: agent API without a token answers %d, want 401", code)
	}
	st := agentState(t, h, "GET", nil, 200)
	if !st.Enabled || !st.ConfigEnabled || st.Source != author.Config || !st.Listening || st.Listen != h.AgentAddr || st.UpdatedAt != nil {
		t.Fatalf("default state: %+v", st)
	}
	for _, bad := range []any{map[string]any{}, map[string]any{"enabled": true, "reset": true}, map[string]any{"reset": false}} {
		agentState(t, h, "PUT", bad, 400)
	}

	st = agentState(t, h, "PUT", map[string]any{"enabled": false}, 200)
	if st.Enabled || !st.ConfigEnabled || st.Source != author.Dashboard || st.Listening || st.UpdatedAt == nil {
		t.Fatalf("off: %+v", st)
	}
	if code := agentStatus(h.AgentAddr); code != 0 {
		t.Fatalf("off: the listener still answers %d", code)
	}

	// Switching on while another process holds the port: 409, still off.
	ln, err := net.Listen("tcp", h.AgentAddr)
	if err != nil {
		t.Fatal(err)
	}
	agentState(t, h, "PUT", map[string]any{"enabled": true}, 409)
	if st = agentState(t, h, "GET", nil, 200); st.Enabled || st.Listening || st.Error == "" {
		t.Fatalf("after a refused switch: %+v", st)
	}
	ln.Close()

	st = agentState(t, h, "PUT", map[string]any{"enabled": true}, 200)
	if !st.Enabled || st.Source != author.Dashboard || !st.Listening || st.Error != "" {
		t.Fatalf("on: %+v", st)
	}
	if code := agentStatus(h.AgentAddr); code != 401 {
		t.Fatalf("on again: %d", code)
	}

	st = agentState(t, h, "PUT", map[string]any{"reset": true}, 200)
	if !st.Enabled || st.Source != author.Config || st.UpdatedAt != nil || !st.Listening {
		t.Fatalf("reset: %+v", st)
	}
}

// TestAgentAPIOffInConfigIsFinal: enabled false in the settings cannot be
// switched on in the dashboard (409 config_limit); a reset is fine.
func TestAgentAPIOffInConfigIsFinal(t *testing.T) {
	addr := apptest.FreeAddr(t)
	h := apptest.New(t, apptest.Options{Listeners: true, ModuleSettings: map[string]string{"agentapi": fmt.Sprintf(`{"enabled": false, "listen": %q}`, addr)}})
	h.Login()
	code, b := h.API("PUT", "/agent-api", map[string]any{"enabled": true})
	if code != 409 || !strings.Contains(string(b), "config_limit") {
		t.Fatalf("switching on against the settings: %d %s", code, b)
	}
	st := agentState(t, h, "PUT", map[string]any{"reset": true}, 200)
	if st.Enabled || st.ConfigEnabled || st.Source != author.Config || st.Listening {
		t.Fatalf("state: %+v", st)
	}
	if code := agentStatus(addr); code != 0 {
		t.Fatalf("the listener answers %d", code)
	}
}

// TestAgentAPIOffSurvivesRestart: switched off in the dashboard, off after a
// restart, although the settings have it on.
func TestAgentAPIOffSurvivesRestart(t *testing.T) {
	addr := apptest.FreeAddr(t)
	o := apptest.Options{Listeners: true, ModuleSettings: api_clients.AgentAPIOn(addr)}
	h := apptest.New(t, o)
	h.Login()
	agentState(t, h, "PUT", map[string]any{"enabled": false}, 200)
	if err := h.Stop(); err != nil {
		t.Fatal(err)
	}
	o.Dir = h.Dir
	h = apptest.New(t, o)
	if code := agentStatus(addr); code != 0 {
		t.Fatalf("after a restart the listener answers %d", code)
	}
	h.Login()
	if st := agentState(t, h, "GET", nil, 200); st.Enabled || st.Source != author.Dashboard || !st.ConfigEnabled {
		t.Fatalf("after a restart: %+v", st)
	}
}

// TestAgentAPIAnyInterfaceNeedsContainer: 0.0.0.0 is for a container. On a
// host the listener stays closed and the state says why; the environment
// variable opens it.
func TestAgentAPIAnyInterfaceNeedsContainer(t *testing.T) {
	if _, err := os.Stat("/.dockerenv"); err == nil || os.Getenv("KUBERNETES_SERVICE_HOST") != "" {
		t.Skip("runs in a container")
	}
	if _, err := os.Stat("/run/.containerenv"); err == nil {
		t.Skip("runs in a container")
	}
	_, port, _ := net.SplitHostPort(apptest.FreeAddr(t))
	o := apptest.Options{Listeners: true, ModuleSettings: api_clients.AgentAPIOn("0.0.0.0:" + port)}
	h := apptest.New(t, o)
	h.Login()
	st := agentState(t, h, "GET", nil, 200)
	if !st.Enabled || st.Listening || !strings.Contains(st.Error, "container") {
		t.Fatalf("on a host: %+v", st)
	}
	if code := agentStatus("127.0.0.1:" + port); code != 0 {
		t.Fatalf("the listener answers %d", code)
	}
	if err := h.Stop(); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SCHILD_AGENT_API_ANY_INTERFACE", "1")
	o.Dir = h.Dir
	apptest.New(t, o)
	if code := agentStatus("127.0.0.1:" + port); code != 401 {
		t.Fatalf("with the variable: %d, want 401", code)
	}
}

// The switch of the agent API is a setting like every other: set in the
// dashboard of one node of a group, it holds on the other, and given back
// there it is given back here.
func TestAgentAPISwitchHoldsOnEveryNodeOfAGroup(t *testing.T) {
	apptest.Parallel(t)
	a, b := group_of_gateways.Pair(t)
	a.H.Login()
	b.H.Login()
	off := false
	if st := agentState(t, a.H, "PUT", map[string]any{"enabled": off}, 200); st.Enabled {
		t.Fatal("web-1 did not switch the agent API off")
	}
	// The switch is stored as an object, and a group shares an object field
	// by field: the fields arrive one by one. web-2 is off as soon as it
	// holds any field without "enabled", and what it sets then loses to
	// the "enabled" of web-1 that arrives a moment later: both stay off.
	// (The test went on at that point and waited a minute for nothing:
	// issue #57.) So web-2 holds every field of the switch of web-1 first.
	stored := func(g *group_of_gateways.GroupNode) map[string]any {
		raw, err := apptest.DatabaseOf(g.H.Gateway).Get(context.Background(), "agent_api_v1")
		if err != nil {
			return nil
		}
		var m map[string]any
		if json.Unmarshal(raw, &m) != nil {
			return nil
		}
		return m
	}
	b.H.WaitFor("the agent API is off on web-2, with every field of the switch of web-1", func() bool {
		st := agentState(t, b.H, "GET", nil, 200)
		want := stored(a)
		return !st.Enabled && st.Source == author.Dashboard && want != nil && reflect.DeepEqual(stored(b), want)
	})
	on := true
	agentState(t, b.H, "PUT", map[string]any{"enabled": on}, 200)
	a.H.WaitFor("the agent API is on again on web-1", func() bool { return agentState(t, a.H, "GET", nil, 200).Enabled })
}

// The switch of the agent API reaches another node of a group field by
// field. A node that holds a part of it without "enabled" keeps what holds:
// it does not close its listener, and it does not say that the dashboard
// switched. Once "enabled" is there, the node follows. (Before, the part was
// read as enabled false: web-2 closed its listener for the moment between
// two fields, also when web-1 switched the agent API on.)
func TestPartOfTheAgentAPISwitchChangesNothing(t *testing.T) {
	apptest.Parallel(t)
	a, b := group_of_gateways.Pair(t)
	b.H.Login()
	for _, g := range []*group_of_gateways.GroupNode{a, b} {
		g := g
		g.H.WaitFor(g.Name+" is in step", func() bool { return group_of_gateways.ClusterOf(g.H.Gateway).InService() })
	}
	hand := func(field, value string) {
		t.Helper()
		entry := `o["` + field + `"]`
		if _, err := group_of_gateways.NodeOf(a.H).Publish(contract.ClassSettings, contract.EntryID("agent_api_v1", entry),
			contract.NewValue(entry, []byte(value), a.Name), false, time.Time{}); err != nil {
			t.Fatal(err)
		}
	}
	stored := func() string {
		raw, _ := apptest.DatabaseOf(b.H.Gateway).Get(context.Background(), "agent_api_v1")
		return string(raw)
	}
	hand("updated_at", `"2026-12-21T10:00:00Z"`)
	hand("user", `"admin"`)
	b.H.WaitFor("web-2 holds the two fields", func() bool {
		return strings.Contains(stored(), "updated_at") && strings.Contains(stored(), "user")
	})
	if st := agentState(t, b.H, "GET", nil, 200); !st.Enabled || st.Source != author.Config {
		t.Fatalf("web-2 holds a part of the switch without \"enabled\" and says %+v, want what the configuration says: enabled, source config", st)
	}
	hand("enabled", "false")
	b.H.WaitFor("web-2 follows once it holds \"enabled\"", func() bool {
		st := agentState(t, b.H, "GET", nil, 200)
		return !st.Enabled && st.Source == author.Dashboard
	})
}

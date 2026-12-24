//go:build !release

package core_test

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	contractapi "github.com/deutschland-schild/schild/contract/agentapi"
	"github.com/deutschland-schild/schild/contract/integration"
	"github.com/deutschland-schild/schild/gateway/internal/apptest"
	"github.com/deutschland-schild/schild/gateway/internal/core"
	"github.com/deutschland-schild/schild/gateway/internal/core/host_commands"
	dashboard "github.com/deutschland-schild/schild/gateway/internal/feature/dashboard/impl"
	integrationapi "github.com/deutschland-schild/schild/gateway/internal/feature/integrationapi/impl"
)

const noDashboard = "schild.dashboard"

// dashClient is a browser on the real listener of the dashboard.
type dashClient struct {
	t    *testing.T
	http *http.Client
	csrf string
}

func newDashClient(t *testing.T) *dashClient {
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	c := &dashClient{t: t, http: &http.Client{Jar: jar, Transport: &http.Transport{}, Timeout: 20 * time.Second}}
	t.Cleanup(c.http.CloseIdleConnections)
	return c
}

// call returns the status 0 when nobody listens.
func (c *dashClient) call(method, addr, path string, body any) (int, string) {
	c.t.Helper()
	b, _ := json.Marshal(body)
	req, err := http.NewRequest(method, "http://"+addr+"/api/v0"+path, bytes.NewReader(b))
	if err != nil {
		c.t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-CSRF-Token", c.csrf)
	resp, err := c.http.Do(req)
	if err != nil {
		return 0, err.Error()
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	var se dashboard.Session
	if json.Unmarshal(raw, &se) == nil && se.CSRFToken != "" {
		c.csrf = se.CSRFToken
	}
	return resp.StatusCode, string(raw)
}

// reloadWith replaces old in schild.yaml by next and reloads.
func reloadWith(t *testing.T, h *apptest.Harness, old, next string) error {
	t.Helper()
	path, text := siteFile(t, h)
	if !strings.Contains(text, old) {
		t.Fatalf("schild.yaml has no %q", old)
	}
	if err := os.WriteFile(path, []byte(strings.Replace(text, old, next, 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := h.Reload()
	if err != nil { // back to what runs
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return err
}

// The commands on the host get a code before the dashboard has a password, also while it is
// switched off.
func TestSetupCodeForTheHost(t *testing.T) {
	core.Parallel(t)
	h := apptest.New(t, apptest.Options{ModuleSettings: map[string]string{"dashboard": `{"enabled": false}`}})
	code := h.Gateway.Control(t.Context(), host_commands.Request{Op: host_commands.OpSetupCode, HostUser: "op"})
	if !code.OK || code.SetupCode == "" {
		t.Errorf("schild dashboard setup-code: %+v", code)
	}
	reset := h.Gateway.Control(t.Context(), host_commands.Request{Op: host_commands.OpResetDashboard, HostUser: "op"})
	if !reset.OK || reset.SetupCode == "" || reset.SetupCode == code.SetupCode {
		t.Errorf("schild dashboard reset-password: %+v", reset)
	}
	if again := h.Gateway.Control(t.Context(), host_commands.Request{Op: host_commands.OpSetupCode, HostUser: "op"}); again.OK {
		t.Errorf("the code of the start is still valid after a reset: %+v", again)
	}
}

// A build without the dashboard protects the websites, and the two APIs answer without the
// pages that are the dashboard's.
func TestGatewayWithoutTheDashboard(t *testing.T) {
	core.Parallel(t)
	h := apptest.New(t, apptest.Options{Without: noDashboard})
	if resp := h.Visit("GET", "/?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E", "203.0.113.9", "", ""); resp.StatusCode != http.StatusForbidden {
		t.Errorf("attack: %d", resp.StatusCode)
	}
	h.Flush()

	// `schild dashboard` is a command of the module, so nobody asks for these.
	for _, op := range []string{host_commands.OpSetupCode, host_commands.OpResetDashboard} {
		if resp := h.Gateway.Control(t.Context(), host_commands.Request{Op: op, HostUser: "op"}); resp.OK || resp.Error != "unknown operation" {
			t.Errorf("%s: %+v", op, resp)
		}
	}

	addr := "127.0.0.1:8789"
	window := "?from=" + time.Now().Add(-time.Hour).UTC().Format(time.RFC3339) + "&to=" + time.Now().Add(time.Minute).UTC().Format(time.RFC3339)
	agent := func(path string) (int, string) {
		req, _ := http.NewRequest(http.MethodGet, "http://"+addr+"/agent/v0"+path, nil)
		req.Header.Set("Authorization", "Bearer "+addAgentToken(t, h, contractapi.ScopeAgentRead))
		w := httptest.NewRecorder()
		agentAPIOf(t, h.Gateway).Handler(addr).ServeHTTP(w, req)
		return w.Code, w.Body.String()
	}
	if code, b := agent("/status"); code != http.StatusOK || !strings.Contains(b, `"overview":null`) || !strings.Contains(b, `"config_sha256"`) {
		t.Errorf("getAgentStatus: %d %s", code, b)
	}
	if code, b := agent("/incidents" + window); code != http.StatusOK || !strings.Contains(b, `"incident"`) || strings.Contains(b, "sites_affected") {
		t.Errorf("listAgentIncidents: %d %s", code, b)
	}
	for _, path := range []string{"/websites", "/websites/test-node", "/requests/false-positives" + window} {
		if code, b := agent(path); code != http.StatusNotFound {
			t.Errorf("%s: %d %s, want 404", path, code, b)
		}
	}
}

// The status of a website is the dashboard's. A portal reads the rest without it.
func TestIntegrationAPIWithoutTheDashboard(t *testing.T) {
	core.Parallel(t)
	h := apptest.New(t, apptest.Options{Without: noDashboard, ModuleSettings: integrationAPIOn("127.0.0.1:8792")})
	server := httptest.NewUnstartedServer(nil)
	server.Config.Handler = apptest.Module[*integrationapi.IntegrationAPIService](h).Handler(server.Listener.Addr().String())
	server.Start()
	defer server.Close()
	p := &portal{t: t, base: server.URL + integration.Prefix, called: map[string]bool{}}
	website := h.Gateway.Sites.View().Websites()[0].ID
	key, _ := addPortalKey(t, h, "portal-a", []string{website}, integration.CapTrafficRead)
	session := p.session(key, website, "u-anna", integration.CapTrafficRead)
	if b := p.ok(integrationapi.OpGetWebsite, http.StatusNotFound, "GET", "/website", session, nil); !strings.Contains(b, "built without the dashboard") {
		t.Errorf("getWebsite: %s", b)
	}
	p.ok(integrationapi.OpGetReport, http.StatusOK, "GET", "/report?"+last5m(), session, nil)
}

// Switched off, nobody listens, and the agent API still has the
// pages of the dashboard.
func TestDashboardOffKeepsItsPages(t *testing.T) {
	h := apptest.New(t, apptest.Options{Listeners: true, ModuleSettings: map[string]string{"dashboard": `{"enabled": false}`}})
	if code, _ := newDashClient(t).call("GET", h.DashAddr, "/auth/session", nil); code != 0 {
		t.Errorf("the dashboard is off and answers %d", code)
	}
	tok := addAgentToken(t, h, contractapi.ScopeAgentRead)
	for _, path := range []string{"/agent/v0/websites", "/agent/v0/status"} {
		if code, b := callAgent(t, h.AgentAddr, tok, "GET", path, ""); code != http.StatusOK || strings.Contains(b, `"overview":null`) {
			t.Errorf("%s: %d %s", path, code, b)
		}
	}
	// A reload switches it on.
	h.ModuleSettings = nil
	if _, err := h.Reload(); err != nil {
		t.Fatal(err)
	}
	if code, b := newDashClient(t).call("GET", h.DashAddr, "/auth/session", nil); code != http.StatusOK {
		t.Errorf("switched on by a reload: %d %s", code, b)
	}
}

// A reload makes the dashboard anew, on the same port or another. The setup code,
// the attempts to log in and the sessions go on.
func TestReloadOfTheDashboard(t *testing.T) {
	h := apptest.New(t, apptest.Options{Listeners: true})
	addr, moved := h.DashAddr, apptest.FreeAddr(t)
	browser, stranger := newDashClient(t), newDashClient(t)
	attempt := func(want int) {
		t.Helper()
		if code, b := stranger.call("POST", addr, "/auth/setup", map[string]string{"password": h.Password, "setup_code": "AAAA-BBBB-CCCC"}); code != want {
			t.Fatalf("a wrong setup code: %d %s, want %d", code, b, want)
		}
	}
	before := apptest.Module[*dashboard.DashboardService](h)
	attempt(http.StatusForbidden)
	attempt(http.StatusForbidden)
	if err := reloadWith(t, h, "node_name: test-node\n", "node_name: test-node\nwaiting_page: {enabled: false}\n"); err != nil {
		t.Fatal(err)
	}
	if apptest.Module[*dashboard.DashboardService](h) == before {
		t.Fatal("the reload kept the dashboard of the config before")
	}
	// The code of the start is still the one.
	if code, b := browser.call("POST", addr, "/auth/setup", map[string]string{"password": h.Password, "setup_code": h.SetupCode}); code != http.StatusOK {
		t.Fatalf("the setup code of the start: %d %s", code, b)
	}
	// Two attempts were before the reload, so three are left.
	login := func(password string) int {
		code, _ := stranger.call("POST", addr, "/auth/login", map[string]string{"password": password})
		return code
	}
	for range 3 {
		if code := login("wrong-password"); code != http.StatusUnauthorized {
			t.Fatalf("a wrong password: %d", code)
		}
	}
	if code := login(h.Password); code != http.StatusTooManyRequests {
		t.Errorf("the sixth attempt: %d, want 429", code)
	}

	// The port and the allowed host names come with a reload.
	for _, settings := range []string{`{"listen": %q}`, `{"listen": %q, "allowed_hosts": ["dash.example"]}`} {
		h.ModuleSettings = map[string]string{"dashboard": fmt.Sprintf(settings, moved)}
		if _, err := h.Reload(); err != nil {
			t.Fatal(err)
		}
	}
	browser.http.CloseIdleConnections()
	if code, _ := browser.call("GET", addr, "/overview", nil); code != 0 {
		t.Errorf("the old address still answers %d", code)
	}
	if code, b := browser.call("GET", moved, "/overview", nil); code != http.StatusOK {
		t.Errorf("the session after two reloads: %d %s", code, b)
	}
	if code, b := browser.call("POST", moved, "/auth/logout", nil); code != http.StatusNoContent {
		t.Errorf("a change after two reloads: %d %s", code, b)
	}
	req, _ := http.NewRequest(http.MethodGet, "http://"+moved+"/api/v0/auth/session", nil)
	req.Host = "dash.example"
	if resp, err := browser.http.Do(req); err != nil || resp.StatusCode != http.StatusOK {
		t.Errorf("the new host name: %v %v", resp, err)
	}
}

// A reload ends the live view as if it were over, so that the browser opens it
// again at the new dashboard.
func TestReloadEndsTheLiveView(t *testing.T) {
	h := apptest.New(t, apptest.Options{Listeners: true})
	browser := newDashClient(t)
	if code, b := browser.call("POST", h.DashAddr, "/auth/setup", map[string]string{"password": h.Password, "setup_code": h.SetupCode}); code != http.StatusOK {
		t.Fatalf("setup: %d %s", code, b)
	}
	ended := make(chan error, 2)
	for _, path := range []string{"/events/stream", "/monitoring/stream"} {
		resp, err := browser.http.Get("http://" + h.DashAddr + "/api/v0" + path)
		if err != nil || resp.StatusCode != http.StatusOK {
			t.Fatalf("%s: %v %v", path, resp, err)
		}
		defer resp.Body.Close()
		go func() {
			sc := bufio.NewScanner(resp.Body)
			sc.Buffer(nil, 4<<20)
			for sc.Scan() {
			}
			ended <- sc.Err()
		}()
	}
	select {
	case err := <-ended:
		t.Fatalf("a stream ended before the reload: %v", err)
	case <-time.After(300 * time.Millisecond):
	}
	if _, err := h.Reload(); err != nil {
		t.Fatal(err)
	}
	limit := time.After(5 * time.Second) // half of what a cut call gets
	for range 2 {
		select {
		case err := <-ended:
			if err != nil {
				t.Errorf("a stream was cut: %v", err)
			}
		case <-limit:
			t.Fatal("a stream is still open")
		}
	}
}

// An address the dashboard cannot have refuses the config, and the dashboard that
// runs stays. A config refused for something else gives the address back.
func TestReloadRefusedByTheDashboardAddress(t *testing.T) {
	h := apptest.New(t, apptest.Options{Listeners: true})
	taken, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer taken.Close()
	stillThere := func() {
		t.Helper()
		browser := newDashClient(t)
		if code, b := browser.call("GET", h.DashAddr, "/auth/session", nil); code != http.StatusOK {
			t.Fatalf("the dashboard that ran: %d %s", code, b)
		}
	}
	h.ModuleSettings = map[string]string{"dashboard": fmt.Sprintf(`{"listen": %q}`, taken.Addr())}
	if _, err := h.Reload(); err == nil || !strings.Contains(err.Error(), "dashboard listener "+taken.Addr().String()) {
		t.Fatalf("a reload to an address in use: %v", err)
	}
	stillThere()

	free := apptest.FreeAddr(t)
	h.ModuleSettings = map[string]string{"dashboard": fmt.Sprintf(`{"listen": %q}`, free),
		"export": fmt.Sprintf(`{"nats": {"enabled": true, "urls": ["nats://127.0.0.1:9"], "creds_file": %q}}`, filepath.Join(h.Dir, "missing"))}
	if _, err := h.Reload(); err == nil || !strings.Contains(err.Error(), "creds_file") {
		t.Fatalf("a reload with a missing file: %v", err)
	}
	stillThere()
	ln, err := net.Listen("tcp", free)
	if err != nil {
		t.Fatalf("the refused config kept the address: %v", err)
	}
	_ = ln.Close()
}

//go:build !release

package test

import (
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/deutschland-schild/schild/contract/author"
	contract "github.com/deutschland-schild/schild/contract/integration"
	"github.com/deutschland-schild/schild/gateway/internal/apptest"
	"github.com/deutschland-schild/schild/gateway/internal/apptest/api_clients"
	"github.com/deutschland-schild/schild/gateway/internal/core/host_commands"
)

// TestReloadMakesModulesAnew (RFC-0153): a reload replaces every module by an
// instance with the settings of the new config, on the same port. What has to
// outlive it does: the access lock, a lock set through the old instance, the
// wrong passwords and the budget of changes.
func TestReloadMakesModulesAnew(t *testing.T) {
	addr, moved := apptest.FreeAddr(t), apptest.FreeAddr(t)
	section := func(addr string, writes int) string {
		return fmt.Sprintf(`{"enabled": true, "listen": %q, "writes_per_hour_per_website": %d}`, addr, writes)
	}
	h := apptest.New(t, apptest.Options{Listeners: true, Caddyfile: apptest.TwoWebsites, ModuleSettings: map[string]string{"integration_api": section(addr, 1)}})
	path := h.CaddyfilePath()
	reload := func(settings string) {
		t.Helper()
		h.ModuleSettings["integration_api"] = settings
		if _, err := h.Reload(); err != nil {
			t.Fatal(err)
		}
		// The old instance closed the idle connections. A client that calls
		// within microseconds may not have noticed yet, with any server.
		http.DefaultClient.CloseIdleConnections()
	}
	key, _ := api_clients.AddPortalKey(t, h, "portal-a", []string{"a.example"}, contract.CapAccessWrite)
	p := &api_clients.Portal{T: t, Base: "http://" + addr + contract.Prefix, Called: map[string]bool{}}
	session := p.Session(key, "a.example", "u-anna", contract.CapAccessWrite)
	p.Ok("setMaintenance", 200, "PUT", "/maintenance", session, map[string]any{"enabled": true, "reason": "moving"})

	before := apptest.AccessLockOf(t, h.Gateway)
	text, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, append(text, "# changed\n"...), 0o600); err != nil {
		t.Fatal(err)
	}
	reload(section(addr, 1))
	after := apptest.AccessLockOf(t, h.Gateway)
	if before == after {
		t.Fatal("the reload kept the instance of the config before")
	}
	if after.MaintenanceOf("a.example") == nil {
		t.Error("the maintenance mode is gone after the reload")
	}
	// The budget of the hour is used up, reload or not.
	if code, b := p.Do("DELETE", "/access", session, nil); code != 429 || !strings.Contains(b, contract.CodeWriteBudget) {
		t.Errorf("a second change after the reload: %d %s, want 429", code, b)
	}
	// A request that began before the reload still holds the old instance.
	if _, err := before.SetMaintenance(t.Context(), "b.example", true, "", author.CLI, ""); err != nil {
		t.Fatal(err)
	}
	if after.MaintenanceOf("b.example") == nil {
		t.Error("a lock set through the old instance is not in force")
	}

	// Its settings come with a reload, the port too.
	reload(section(moved, 5))
	p.Base = "http://" + moved + contract.Prefix
	p.Ok("removeMaintenance", 204, "DELETE", "/access", session, nil)
	if resp, err := http.Get("http://" + addr + contract.Prefix + "/openapi.json"); err == nil {
		_ = resp.Body.Close()
		t.Errorf("the old address still answers: %d", resp.StatusCode)
	}
	reload(`{"enabled": false}`)
	if resp, err := http.Get(p.Base + "/openapi.json"); err == nil {
		_ = resp.Body.Close()
		t.Errorf("the API answers after it was switched off: %d", resp.StatusCode)
	}
	// The commands and the gate ask the instance that runs.
	if r := h.Gateway.Control(t.Context(), host_commands.Request{Op: "access_list", Body: []byte("{}")}); !r.OK || !strings.Contains(string(r.Body), `"website":"b.example"`) {
		t.Errorf("schild lock status after the reloads: %s %s", r.Error, r.Body)
	}
	_, port, _ := strings.Cut(h.IngressAddr, ":")
	if code, _ := apptest.GetHost(t, "http://"+h.IngressAddr+"/", "b.example:"+port); code != http.StatusServiceUnavailable {
		t.Errorf("b.example is in maintenance and answers %d", code)
	}
}

// TestReloadLetsCallsEnd: a call on its way when a reload comes gets its
// answer from the old instance.
func TestReloadLetsCallsEnd(t *testing.T) {
	addr := apptest.FreeAddr(t)
	h := apptest.New(t, apptest.Options{Listeners: true, Caddyfile: apptest.TwoWebsites,
		ModuleSettings: api_clients.IntegrationAPIOn(addr)})
	key, _ := api_clients.AddPortalKey(t, h, "portal-a", []string{"a.example"}, contract.CapTrafficRead)
	// The body comes in two parts, the reload in between.
	body, send := io.Pipe()
	req, err := http.NewRequest(http.MethodPost, "http://"+addr+contract.Prefix+"/sessions", body)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+key)
	req.Header.Set("Content-Type", "application/json")
	type answer struct {
		code int
		err  error
	}
	done := make(chan answer, 1)
	go func() {
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			done <- answer{err: err}
			return
		}
		defer resp.Body.Close()
		done <- answer{code: resp.StatusCode}
	}()
	if _, err := io.WriteString(send, `{"website":"a.example",`); err != nil {
		t.Fatal(err)
	}
	time.Sleep(100 * time.Millisecond) // the server has the first part
	if _, err := h.Reload(); err != nil {
		t.Fatal(err)
	}
	_, _ = io.WriteString(send, `"capabilities":["traffic:read"],"actor":"u-1"}`)
	_ = send.Close()
	if a := <-done; a.err != nil || a.code >= 500 {
		t.Errorf("the call ended with %d %v", a.code, a.err)
	} else {
		t.Logf("answer %d", a.code)
	}
}

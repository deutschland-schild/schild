//go:build !release

package core_test

import (
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	contract "github.com/deutschland-schild/schild/contract/integration"
	"github.com/deutschland-schild/schild/gateway/internal/apptest"
	"github.com/deutschland-schild/schild/gateway/internal/core/host_commands"
)

// TestReloadMakesModulesAnew (RFC-0153): a reload replaces every module by an
// instance with the settings of the new config, on the same port. What has to
// outlive it does: the access lock, a lock set through the old instance, the
// wrong passwords and the budget of changes.
func TestReloadMakesModulesAnew(t *testing.T) {
	addr, moved := apptest.FreeAddr(t), apptest.FreeAddr(t)
	section := func(addr string, writes int) string {
		return fmt.Sprintf("integration_api: {enabled: true, listen: %q, writes_per_hour: %d}\n", addr, writes)
	}
	h := apptest.New(t, apptest.Options{Listeners: true, Caddyfile: twoWebsites, Extra: section(addr, 1)})
	path := filepath.Join(h.Dir, "schild.yaml")
	reload := func(old, next string) {
		t.Helper()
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
		// The old instance closed the idle connections. A client that calls
		// within microseconds may not have noticed yet, with any server.
		http.DefaultClient.CloseIdleConnections()
	}
	key, _ := addPortalKey(t, h, "portal-a", []string{"a.example"}, contract.CapAccessWrite)
	p := &portal{t: t, base: "http://" + addr + contract.Prefix, called: map[string]bool{}}
	session := p.session(key, "a.example", "u-anna", contract.CapAccessWrite)
	p.ok("setMaintenance", 200, "PUT", "/maintenance", session, map[string]any{"enabled": true, "reason": "moving"})

	before := locks(t, h.Gateway)
	reload("agent_api:", "waiting_page: {enabled: false}\nagent_api:")
	after := locks(t, h.Gateway)
	if before == after {
		t.Fatal("the reload kept the instance of the config before")
	}
	if after.MaintenanceOf("a.example") == nil {
		t.Error("the maintenance mode is gone after the reload")
	}
	// The budget of the hour is used up, reload or not.
	if code, b := p.do("DELETE", "/access", session, nil); code != 429 || !strings.Contains(b, contract.CodeWriteBudget) {
		t.Errorf("a second change after the reload: %d %s, want 429", code, b)
	}
	// A request that began before the reload still holds the old instance.
	if _, err := before.SetMaintenance(t.Context(), "b.example", true, "", "cli", ""); err != nil {
		t.Fatal(err)
	}
	if after.MaintenanceOf("b.example") == nil {
		t.Error("a lock set through the old instance is not in force")
	}

	// Its settings come with a reload, the port too.
	reload(section(addr, 1), section(moved, 5))
	p.base = "http://" + moved + contract.Prefix
	p.ok("removeMaintenance", 204, "DELETE", "/access", session, nil)
	if resp, err := http.Get("http://" + addr + contract.Prefix + "/openapi.json"); err == nil {
		_ = resp.Body.Close()
		t.Errorf("the old address still answers: %d", resp.StatusCode)
	}
	reload(section(moved, 5), "integration_api: {enabled: false}\n")
	if resp, err := http.Get(p.base + "/openapi.json"); err == nil {
		_ = resp.Body.Close()
		t.Errorf("the API answers after it was switched off: %d", resp.StatusCode)
	}
	// The commands and the gate ask the instance that runs.
	if r := h.Gateway.Control(t.Context(), host_commands.Request{Op: host_commands.OpAccessList}); !r.OK || len(r.Access) == 0 {
		t.Errorf("schild lock status after the reloads: %+v", r)
	}
	_, port, _ := strings.Cut(h.IngressAddr, ":")
	if code, _ := getHost(t, "http://"+h.IngressAddr+"/", "b.example:"+port); code != http.StatusServiceUnavailable {
		t.Errorf("b.example is in maintenance and answers %d", code)
	}
}

// TestReloadLetsCallsEnd: a call on its way when a reload comes gets its
// answer from the old instance.
func TestReloadLetsCallsEnd(t *testing.T) {
	addr := apptest.FreeAddr(t)
	h := apptest.New(t, apptest.Options{Listeners: true, Caddyfile: twoWebsites,
		Extra: fmt.Sprintf("integration_api: {enabled: true, listen: %q}\n", addr)})
	key, _ := addPortalKey(t, h, "portal-a", []string{"a.example"}, contract.CapTrafficRead)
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

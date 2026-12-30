//go:build !release

package caddyplugin

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"strings"
	"testing"

	"github.com/caddyserver/caddy/v2"

	"github.com/deutschland-schild/schild/gateway/internal/core/host_commands"
)

// TestAdaptedSiteServes loads an adapted Caddyfile: requests pass the gate,
// an attack is blocked, and the admin API answers on its socket, which only
// its owner opens.
func TestAdaptedSiteServes(t *testing.T) {
	s := startIngress(t, "a.example.test")
	if code, body := do(t, s.addr, "/hello", ""); code != 200 || body != "app ok" {
		t.Fatalf("clean: %d %q", code, body)
	}
	if code, _ := do(t, s.addr, "/?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E", ""); code != 403 {
		t.Fatalf("attack: %d", code)
	}
	sock := host_commands.SocketPath(s.dir)
	if fi, err := os.Stat(sock); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("admin socket: %v %v", fi, err)
	}
	client := &http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return new(net.Dialer).DialContext(ctx, "unix", sock)
	}}}
	defer client.CloseIdleConnections()
	resp, err := client.Get("http://127.0.0.1/config/apps/schild/node_name")
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("admin API: %d", resp.StatusCode)
	}
}

// TestSiteOnTheAddressOfTheDashboard: a config whose settings changed behind the adapter is
// checked again when it is loaded, also for `caddy validate`, which starts nothing.
func TestSiteOnTheAddressOfTheDashboard(t *testing.T) {
	s := writeIngress(t, "a.example.test")
	cfg, err := s.adapt()
	if err != nil {
		t.Fatal(err)
	}
	validate := func(settings string) error {
		t.Helper()
		var edited caddy.Config
		if err := json.Unmarshal(editSettings(t, cfg, map[string]string{"dashboard": settings}), &edited); err != nil {
			t.Fatal(err)
		}
		return caddy.Validate(&edited)
	}
	if err := validate(fmt.Sprintf(`{"listen": %q}`, s.addr)); err == nil || !strings.Contains(err.Error(), "dashboard.listen "+s.addr) {
		t.Errorf("load with a website on the dashboard: %v", err)
	}
	if err := validate(fmt.Sprintf(`{"listen": %q, "enabled": false}`, s.addr)); err != nil {
		t.Errorf("the dashboard is off: %v", err)
	}
}

// editSettings changes the settings of modules in cfg, as an operator edits the JSON of Caddy.
func editSettings(t *testing.T, cfg []byte, settings map[string]string) []byte {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(cfg, &m); err != nil {
		t.Fatal(err)
	}
	loaded := m["apps"].(map[string]any)["schild"].(map[string]any)["modules"].(map[string]any)
	for name, s := range settings {
		loaded[name] = json.RawMessage(s)
	}
	edited, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return edited
}

//go:build !release

package test

import (
	"net"
	"net/http"
	"strings"
	"testing"

	"github.com/deutschland-schild/schild/gateway/internal/apptest"
	"github.com/deutschland-schild/schild/gateway/internal/apptest/api_clients"
	"github.com/deutschland-schild/schild/gateway/internal/core/caddy_config"
	"github.com/deutschland-schild/schild/gateway/internal/core/caddymodule"
	"github.com/deutschland-schild/schild/gateway/internal/core/gateway_settings"
)

// No two listeners of schild share an address (ADR-0007), also when one lies in
// the settings of the gateway and the other with a module.
func TestListenersOfModulesHaveTheirOwnAddress(t *testing.T) {
	apptest.Parallel(t)
	const portalOn, agentOn = `{"enabled": true, "listen": "127.0.0.1:9555"}`, `{"listen": "127.0.0.1:9555"}`
	for _, c := range []struct {
		name, health string
		settings     map[string]string
		refused      []string // what the error names, nil: valid
	}{
		{name: "the defaults"},
		{"integration API and dashboard", "", map[string]string{"integration_api": portalOn, "dashboard": `{"listen": "127.0.0.1:9555"}`}, []string{"integration_api.listen 127.0.0.1:9555", "dashboard.listen"}},
		{"integration API and metrics", "", map[string]string{"metrics": `{"listen": "127.0.0.1:9555"}`, "integration_api": portalOn}, []string{"metrics.listen 127.0.0.1:9555", "integration_api.listen"}},
		{"integration API and health", "127.0.0.1:9555", map[string]string{"integration_api": portalOn}, []string{"integration_api.listen 127.0.0.1:9555", "health"}},
		{"integration API and agent API", "", map[string]string{"integration_api": portalOn, "agent_api": agentOn}, []string{"integration_api.listen 127.0.0.1:9555", "agent_api.listen"}},
		{"integration API and cluster", "", map[string]string{"integration_api": portalOn, "cluster": `{"enabled": true, "listen": "127.0.0.1:9555", "secret_file": "/etc/schild/secret"}`}, []string{"integration_api.listen 127.0.0.1:9555", "cluster.listen"}},
		{"another spelling of an IPv6 address", "[0:0:0:0:0:0:0:1]:9555", map[string]string{"integration_api": `{"enabled": true, "listen": "[::1]:9555"}`}, []string{"integration_api.listen [::1]:9555", "health"}},
		{"agent API and dashboard", "", map[string]string{"agent_api": agentOn, "dashboard": `{"listen": "127.0.0.1:9555"}`}, []string{"agent_api.listen", "dashboard.listen 127.0.0.1:9555"}},
		{"agent API and metrics", "", map[string]string{"metrics": `{"listen": "127.0.0.1:9555"}`, "agent_api": agentOn}, []string{"metrics.listen 127.0.0.1:9555", "agent_api.listen"}},
		{"agent API and health", "127.0.0.1:9555", map[string]string{"agent_api": agentOn}, []string{"agent_api.listen 127.0.0.1:9555", "health"}},
		{"agent API and the default of the dashboard", "", map[string]string{"agent_api": `{"listen": "127.0.0.1:8788"}`}, []string{"agent_api.listen", "dashboard.listen 127.0.0.1:8788"}},
		{"agent API switched off, and metrics", "", map[string]string{"metrics": `{"listen": "127.0.0.1:9555"}`, "agent_api": `{"enabled": false, "listen": "127.0.0.1:9555"}`}, []string{"metrics.listen 127.0.0.1:9555", "agent_api.listen"}},
		{"agent API on the port of a dashboard that moved", "", map[string]string{"agent_api": `{"listen": "127.0.0.1:8788"}`, "dashboard": `{"listen": "127.0.0.1:9556"}`}, nil},
		{"integration API switched off", "", map[string]string{"integration_api": `{"listen": "127.0.0.1:9555"}`, "dashboard": `{"listen": "127.0.0.1:9555"}`}, nil},
	} {
		err := caddy_config.CheckModuleListeners(gateway_settings.GatewaySettings{Health: c.health}, apptest.LoadModulesWith(t, caddymodule.Modules(), c.settings).Factories)
		if (err == nil) != (c.refused == nil) {
			t.Errorf("%s: %v", c.name, err)
		}
		for _, name := range c.refused {
			if err != nil && !strings.Contains(err.Error(), name) {
				t.Errorf("%s: %v does not name %s", c.name, err, name)
			}
		}
	}
}

// Without Caddy the core refuses such a config itself.
func TestStartRefusedByTheAddressOfAnotherListener(t *testing.T) {
	apptest.Parallel(t)
	h := apptest.New(t, apptest.Options{NewFails: true, ModuleSettings: map[string]string{"integration_api": api_clients.IntegrationAPIOn("127.0.0.1:9555")["integration_api"], "agent_api": `{"listen": "127.0.0.1:9555"}`}})
	if !strings.Contains(h.NewErr.Error(), "agent_api.listen") {
		t.Errorf("%v does not name agent_api.listen", h.NewErr)
	}
}

// No website shares an address with the listener of a module (ADR-0007), whose settings
// the adapter does not see: neither at a start nor after a reload. A refused reload
// changes nothing.
func TestNoWebsiteOnTheListenerOfAModule(t *testing.T) {
	addr := apptest.FreeAddr(t)
	_, port, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatal(err)
	}
	website := "{\n\tauto_https off\n}\nhttp://a.example:" + port + " {\n\tschild\n\treverse_proxy {backend}\n}\n"
	for module, settings := range map[string]map[string]string{
		"integration_api": api_clients.IntegrationAPIOn(addr),
		"agent_api":       api_clients.AgentAPIOn(addr),
	} {
		t.Run(module, func(t *testing.T) {
			refusal := module + ".listen " + addr + " is also the address of a website"
			refused := apptest.New(t, apptest.Options{Listeners: true, Caddyfile: website, ModuleSettings: settings, StartFails: true})
			if err := refused.Stop(); err == nil || !strings.Contains(err.Error(), refusal) {
				t.Errorf("start: %v, want %q", err, refusal)
			}
			h := apptest.New(t, apptest.Options{Listeners: true, Caddyfile: website})
			before := h.Gateway.RunningModules()[0]
			h.ModuleSettings = settings
			if _, err := h.Reload(); err == nil || !strings.Contains(err.Error(), refusal) {
				t.Errorf("reload: %v, want %q", err, refusal)
			}
			if h.Gateway.RunningModules()[0] != before {
				t.Error("the refused reload replaced the modules")
			}
			if code, _ := apptest.GetHost(t, "http://"+addr+"/", "a.example:"+port); code != http.StatusOK {
				t.Errorf("the website answers %d after the refused reload", code)
			}
		})
	}
}

//go:build !release

package test

import (
	"net"
	"net/http"
	"strings"
	"testing"

	"github.com/deutschland-schild/schild/contract/config"
	"github.com/deutschland-schild/schild/gateway/caddyplugin"
	"github.com/deutschland-schild/schild/gateway/internal/apptest"
	"github.com/deutschland-schild/schild/gateway/internal/apptest/api_clients"
	"github.com/deutschland-schild/schild/gateway/internal/core/caddy_config"
)

// No two listeners of schild share an address (ADR-0007), also when one lies in
// schild.yaml and the other with a module.
func TestListenersOfModulesHaveTheirOwnAddress(t *testing.T) {
	apptest.Parallel(t)
	const portalOn, agentOn = `{"enabled": true, "listen": "127.0.0.1:9555"}`, `{"listen": "127.0.0.1:9555"}`
	for _, c := range []struct {
		name, yaml string
		settings   map[string]string
		refused    []string // what the error names, nil: valid
	}{
		{name: "the defaults"},
		{"integration API and dashboard", "", map[string]string{"integrationapi": portalOn, "dashboard": `{"listen": "127.0.0.1:9555"}`}, []string{"integrationapi.listen 127.0.0.1:9555", "dashboard.listen"}},
		{"integration API and metrics", "", map[string]string{"metrics": `{"listen": "127.0.0.1:9555"}`, "integrationapi": portalOn}, []string{"metrics.listen 127.0.0.1:9555", "integrationapi.listen"}},
		{"integration API and health", "listen: {health: \"127.0.0.1:9555\"}\n", map[string]string{"integrationapi": portalOn}, []string{"integrationapi.listen 127.0.0.1:9555", "listen.health"}},
		{"integration API and agent API", "", map[string]string{"integrationapi": portalOn, "agentapi": agentOn}, []string{"integrationapi.listen 127.0.0.1:9555", "agentapi.listen"}},
		{"integration API and cluster", "", map[string]string{"integrationapi": portalOn, "cluster": `{"enabled": true, "listen": "127.0.0.1:9555", "secret_file": "/etc/schild/secret"}`}, []string{"integrationapi.listen 127.0.0.1:9555", "cluster.listen"}},
		{"another spelling of an IPv6 address", "listen: {health: \"[0:0:0:0:0:0:0:1]:9555\"}\n", map[string]string{"integrationapi": `{"enabled": true, "listen": "[::1]:9555"}`}, []string{"integrationapi.listen [::1]:9555", "listen.health"}},
		{"agent API and dashboard", "", map[string]string{"agentapi": agentOn, "dashboard": `{"listen": "127.0.0.1:9555"}`}, []string{"agentapi.listen", "dashboard.listen 127.0.0.1:9555"}},
		{"agent API and metrics", "", map[string]string{"metrics": `{"listen": "127.0.0.1:9555"}`, "agentapi": agentOn}, []string{"metrics.listen 127.0.0.1:9555", "agentapi.listen"}},
		{"agent API and health", "listen: {health: \"127.0.0.1:9555\"}\n", map[string]string{"agentapi": agentOn}, []string{"agentapi.listen 127.0.0.1:9555", "listen.health"}},
		{"agent API and the default of the dashboard", "", map[string]string{"agentapi": `{"listen": "127.0.0.1:8788"}`}, []string{"agentapi.listen", "dashboard.listen 127.0.0.1:8788"}},
		{"agent API switched off, and metrics", "", map[string]string{"metrics": `{"listen": "127.0.0.1:9555"}`, "agentapi": `{"enabled": false, "listen": "127.0.0.1:9555"}`}, []string{"metrics.listen 127.0.0.1:9555", "agentapi.listen"}},
		{"agent API on the port of a dashboard that moved", "", map[string]string{"agentapi": `{"listen": "127.0.0.1:8788"}`, "dashboard": `{"listen": "127.0.0.1:9556"}`}, nil},
		{"integration API switched off", "", map[string]string{"integrationapi": `{"listen": "127.0.0.1:9555"}`, "dashboard": `{"listen": "127.0.0.1:9555"}`}, nil},
	} {
		cfg, err := config.ParseSite([]byte("config_version: 0\nnode_name: t\nupstream: {url: \"http://127.0.0.1:9\"}\n" + c.yaml))
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		err = caddy_config.CheckModuleListeners(cfg, apptest.LoadModulesWith(t, caddyplugin.Modules(), c.settings).Factories)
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
	h := apptest.New(t, apptest.Options{NewFails: true, ModuleSettings: map[string]string{"integrationapi": api_clients.IntegrationAPIOn("127.0.0.1:9555")["integrationapi"], "agentapi": `{"listen": "127.0.0.1:9555"}`}})
	if !strings.Contains(h.NewErr.Error(), "agentapi.listen") {
		t.Errorf("%v does not name agentapi.listen", h.NewErr)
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
		"integrationapi": api_clients.IntegrationAPIOn(addr),
		"agentapi":       api_clients.AgentAPIOn(addr),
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

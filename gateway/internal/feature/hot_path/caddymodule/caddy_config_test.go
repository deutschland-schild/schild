package caddymodule

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/deutschland-schild/schild/contract/config"
	"github.com/deutschland-schild/schild/gateway/internal/apptest/embedded_caddy"
	"github.com/deutschland-schild/schild/gateway/internal/core/caddy_config"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/feature/hot_path"
)

// checkedCaddyfile is the config of a Caddyfile for a gateway with the hot path alone, which
// changes and checks it.
func checkedCaddyfile(caddyfile, dataDir string) (*caddy_config.Ingress, error) {
	return checkedConfig(config.Ingress{Caddyfile: caddyfile}, dataDir)
}

func checkedConfig(ingress config.Ingress, dataDir string) (*caddy_config.Ingress, error) {
	return configOf(new(HotPathServiceFactory), ingress, dataDir)
}

func configOf(hotPath *HotPathServiceFactory, ingress config.Ingress, dataDir string) (*caddy_config.Ingress, error) {
	n, err := caddy_config.ConfigFor{Site: &config.Site{Ingress: ingress}, DataDir: dataDir, Loaded: map[string]modules.SchildServiceFactory{"schild.hot_path": hotPath}}.CheckCaddyfile(nil, nil)
	return n.Ingress, err
}

func wrappersOf(t *testing.T, server map[string]any) []string {
	t.Helper()
	var out []string
	for _, w := range server["listener_wrappers"].([]any) {
		m := w.(map[string]any)
		name := m["wrapper"].(string)
		if m["proxied"] == true {
			name += "+proxied"
		}
		out = append(out, name)
	}
	return out
}

// Every server refuses QUIC 0-RTT, also when the Caddyfile allows it: early
// data can be replayed.
func TestIngressRefusesEarlyData(t *testing.T) {
	dir := embedded_caddy.Dir(t)
	p := embedded_caddy.WriteFile(t, dir, "Caddyfile", "{\n\tservers {\n\t\tprotocols h1 h2 h3\n\t}\n}\nhttps://a.example.test {\n\ttls internal\n\tschild\n\treverse_proxy 127.0.0.1:9\n}\nhttp://b.example.test:8081 {\n\tschild\n\treverse_proxy 127.0.0.1:9\n}\n")
	ing, err := checkedCaddyfile(p, "/var/lib/schild")
	if err != nil {
		t.Fatal(err)
	}
	var m struct {
		Apps struct {
			HTTP struct {
				Servers map[string]map[string]any `json:"servers"`
			} `json:"http"`
		} `json:"apps"`
	}
	if err := json.Unmarshal(ing.JSON, &m); err != nil {
		t.Fatal(err)
	}
	if len(m.Apps.HTTP.Servers) < 2 {
		t.Fatalf("servers: %v", m.Apps.HTTP.Servers)
	}
	for name, s := range m.Apps.HTTP.Servers {
		if s["allow_0rtt"] != false {
			t.Errorf("server %s: allow_0rtt %v", name, s["allow_0rtt"])
		}
	}
}

func TestExposeServerHeaders(t *testing.T) {
	dir := embedded_caddy.Dir(t)
	cf := embedded_caddy.WriteFile(t, dir, "Caddyfile", "http://app.example.test {\n\tschild\n\trespond ok\n}\n")
	for expose, want := range map[bool]bool{false: true, true: false} {
		hotPath := new(HotPathServiceFactory)
		hotPath.ExposeServerHeaders = expose
		ing, err := configOf(hotPath, config.Ingress{Caddyfile: cf}, dir)
		if err != nil {
			t.Fatal(err)
		}
		if got := strings.Contains(string(ing.JSON), `"Via"`); got != want {
			t.Errorf("expose %v: Via in the config %v", expose, got)
		}
	}
}

// A validation has no limiter, and the JSON stays a valid config for it.
func TestValidateWithTheWrapper(t *testing.T) {
	dir := embedded_caddy.Dir(t)
	cf := embedded_caddy.WriteFile(t, dir, "Caddyfile", "{\n\tskip_install_trust\n}\n\napp.example.test {\n\ttls internal\n\tschild\n\trespond 200\n}\n")
	ing, err := checkedCaddyfile(cf, dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := ing.Validate(); err != nil {
		t.Fatal(err)
	}
	var m struct {
		Apps struct {
			HTTP struct {
				Servers map[string]map[string]any `json:"servers"`
			} `json:"http"`
		} `json:"apps"`
	}
	if err := json.Unmarshal(ing.JSON, &m); err != nil {
		t.Fatal(err)
	}
	if len(m.Apps.HTTP.Servers) != 2 {
		t.Fatalf("%d servers: %v", len(m.Apps.HTTP.Servers), m.Apps.HTTP.Servers)
	}
	for name, s := range m.Apps.HTTP.Servers {
		if w := wrappersOf(t, s); w[0] != hot_path.ConnectionLimitsWrapper {
			t.Fatalf("%s: %v", name, w)
		}
	}
}

// AC-9 of RFC-0174: a site that reaches a backend without schild refuses the config, where
// it is checked on its own (`schild ingress validate`, a start) and at a reload.
func TestNoBackendWithoutSchild(t *testing.T) {
	dir := embedded_caddy.Dir(t)
	site := &config.Site{Ingress: config.Ingress{TrustedProxies: []string{"192.0.2.0/24"}}}
	check := func(text string, running []byte) (*caddy_config.CheckedCaddyfile, error) {
		site.Ingress.Caddyfile = embedded_caddy.WriteFile(t, dir, "Caddyfile", text)
		return caddy_config.ConfigFor{Site: site, DataDir: dir, RunningJSON: running,
			Loaded: map[string]modules.SchildServiceFactory{"schild.hot_path": new(HotPathServiceFactory)}}.CheckCaddyfile(nil, nil)
	}
	first, err := check("http://a.example.test {\n\tschild\n\treverse_proxy 127.0.0.1:9\n}\n", nil)
	if err != nil {
		t.Fatal(err)
	}
	if w := first.WarningsOfModules; len(w) != 1 || !strings.Contains(w[0], "trusted_proxies") {
		t.Errorf("warnings on its own %q", w)
	}
	for _, running := range [][]byte{nil, first.Ingress.JSON} {
		n, err := check("http://a.example.test {\n\tschild\n\treverse_proxy 127.0.0.1:9\n}\nhttp://b.example.test {\n\treverse_proxy 127.0.0.1:9\n}\n", running)
		if err == nil || !strings.Contains(err.Error(), "site b.example.test reaches reverse_proxy 127.0.0.1:9 without schild") {
			t.Errorf("next to a running config %v: %v", running != nil, err)
		}
		if len(n.Ingress.Check.Errors) != 1 {
			t.Errorf("lines %q", n.Ingress.Check.Errors)
		}
		if running != nil && len(n.WarningsOfModules) > 0 {
			t.Errorf("a reload repeats the warnings of the command: %q", n.WarningsOfModules)
		}
	}
}

// changesLater is a module that changes the config after the hot path has.
type changesLater struct {
	modules.SchildServiceFactory
	change func(servers map[string]any)
}

func (m changesLater) ChangeCaddyConfig(next map[string]any, _ modules.CaddyConfigFor) error {
	m.change(next["apps"].(map[string]any)["http"].(map[string]any)["servers"].(map[string]any))
	return nil
}

// Threat 2 of RFC-0174: no module gets a server past the limits of connections.
func TestEveryServerStaysHardened(t *testing.T) {
	dir := embedded_caddy.Dir(t)
	caddyfile := embedded_caddy.WriteFile(t, dir, "Caddyfile", "http://a.example.test {\n\tschild\n\treverse_proxy 127.0.0.1:9\n}\n")
	srv0 := func(change func(server map[string]any, routes, wrappers []any)) func(servers map[string]any) {
		return func(servers map[string]any) {
			server := servers["srv0"].(map[string]any)
			change(server, server["routes"].([]any), server["listener_wrappers"].([]any))
		}
	}
	const wrapper, routes, earlyData = "limits of connections do not come first", "first routes are not those of schild", "allows QUIC 0-RTT"
	for name, c := range map[string]struct {
		change func(servers map[string]any)
		says   string
	}{
		"a new server": {func(servers map[string]any) { servers["mine"] = map[string]any{"listen": []any{":8099"}} }, wrapper},
		"0-RTT":        {srv0(func(server map[string]any, _, _ []any) { server["allow_0rtt"] = true }), earlyData},
		"no wrapper":   {srv0(func(server map[string]any, _, _ []any) { delete(server, "listener_wrappers") }), wrapper},
		"a wrapper in front": {srv0(func(server map[string]any, _, wrappers []any) {
			server["listener_wrappers"] = append([]any{map[string]any{"wrapper": "http_redirect"}}, wrappers...)
		}), wrapper},
		"the proxy protocol": {srv0(func(server map[string]any, _, wrappers []any) {
			server["listener_wrappers"] = append([]any{wrappers[0], map[string]any{"wrapper": "proxy_protocol", "allow": []any{"192.0.2.0/24"}}}, wrappers[1:]...)
		}), wrapper},
		"no routes":             {srv0(func(server map[string]any, _, _ []any) { server["routes"] = []any{} }), routes},
		"the headers are shown": {srv0(func(server map[string]any, routes, _ []any) { server["routes"] = routes[1:] }), routes},
		"no request seen": {srv0(func(server map[string]any, routes, _ []any) {
			server["routes"] = append([]any{routes[0]}, routes[2:]...)
		}), routes},
		"the other way round":   {srv0(func(server map[string]any, routes, _ []any) { routes[0], routes[1] = routes[1], routes[0] }), routes},
		"an answer before both": {srv0(func(server map[string]any, routes, _ []any) { server["routes"] = append([]any{answers()}, routes...) }), routes},
		"an answer between them": {srv0(func(server map[string]any, routes, _ []any) {
			server["routes"] = append([]any{routes[0], answers()}, routes[1:]...)
		}), routes},
	} {
		_, err := caddy_config.ConfigFor{Site: &config.Site{Ingress: config.Ingress{Caddyfile: caddyfile}}, DataDir: dir,
			Loaded: map[string]modules.SchildServiceFactory{"schild.hot_path": new(HotPathServiceFactory), "schild.later": changesLater{change: c.change}}}.CheckCaddyfile(nil, nil)
		if err == nil || !strings.Contains(err.Error(), c.says) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func answers() map[string]any {
	return map[string]any{"handle": []any{map[string]any{"handler": "static_response", "body": "mine"}}}
}

// An operator can give a server any name, also the one that schild gives the server of its
// redirects. The error routes of such a server reach a backend like those of any other.
func TestErrorsOfAServerNamedLikeTheRedirects(t *testing.T) {
	dir := embedded_caddy.Dir(t)
	caddyfile := embedded_caddy.WriteFile(t, dir, "Caddyfile", "{\n\tservers :8443 {\n\t\tname schild_redirects\n\t\tstrict_sni_host on\n\t}\n}\n:8443 {\n\ttls internal {\n\t\ton_demand\n\t}\n\thandle_errors {\n\t\treverse_proxy 127.0.0.1:9\n\t}\n}\nhttp://g.example.test:8090 {\n\tschild\n\treverse_proxy 127.0.0.1:9\n}\n")
	if _, err := checkedCaddyfile(caddyfile, dir); err == nil || !strings.Contains(err.Error(), "without schild") {
		t.Errorf("accepted: %v", err)
	}
}

// The server of the redirects is schild's own. It has no trusted_proxies, and that is no
// matter of the Caddyfile.
func TestNoWarningAboutTheRedirects(t *testing.T) {
	dir := embedded_caddy.Dir(t)
	caddyfile := embedded_caddy.WriteFile(t, dir, "Caddyfile", "{\n\tservers {\n\t\ttrusted_proxies static 192.0.2.0/24\n\t}\n}\napp.example.test {\n\ttls internal\n\tschild\n\trespond 200\n}\n")
	ing, err := checkedConfig(config.Ingress{Caddyfile: caddyfile, TrustedProxies: []string{"192.0.2.0/24"}}, dir)
	if err != nil || !strings.Contains(string(ing.JSON), `"schild_redirects"`) {
		t.Fatalf("%v", err)
	}
	if len(ing.Check.Warnings) > 0 {
		t.Errorf("warnings %q", ing.Check.Warnings)
	}
}

package caddymodule

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"github.com/deutschland-schild/schild/gateway/internal/apptest/embedded_caddy"
	"github.com/deutschland-schild/schild/gateway/internal/feature/hot_path"
)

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

// The wrapper stands before TLS, wherever the operator put the other ones.
func TestLimitConnsOrder(t *testing.T) {
	for _, c := range []struct {
		name string
		in   []any
		want string
	}{
		{"nothing", nil, "schild_conns tls"},
		{"after tls by default", []any{map[string]any{"wrapper": "http_redirect"}}, "schild_conns tls http_redirect"},
		{"tls written out", []any{map[string]any{"wrapper": "http_redirect"}, map[string]any{"wrapper": "tls"}}, "schild_conns http_redirect tls"},
		{"proxy protocol", []any{map[string]any{"wrapper": "proxy_protocol"}, map[string]any{"wrapper": "tls"}}, "schild_conns+proxied proxy_protocol tls"},
	} {
		s := map[string]any{}
		if c.in != nil {
			s["listener_wrappers"] = c.in
		}
		limitConns(s)
		if got := strings.Join(wrappersOf(t, s), " "); got != c.want {
			t.Errorf("%s: %s", c.name, got)
		}
	}
}

func TestRedirectListeners(t *testing.T) {
	site := func(listen ...any) map[string]any {
		return map[string]any{"listen": listen, "routes": []any{map[string]any{"match": []any{map[string]any{"host": []any{"a.example"}}}}}}
	}
	cases := []struct {
		name    string
		http    map[string]any
		servers map[string]any
		want    string
	}{
		{"https site", nil, map[string]any{"srv0": site(":443")}, ":80"},
		{"a server has the port", nil, map[string]any{"srv0": site(":443"), "srv1": site(":80")}, ""},
		{"own ports", map[string]any{"https_port": float64(8443), "http_port": float64(8080)}, map[string]any{"srv0": site(":8443")}, ":8080"},
		{"a site on another port", nil, map[string]any{"srv0": site(":9443")}, ":80"},
		{"http only", nil, map[string]any{"srv0": site(":80")}, ""},
		{"bound address", nil, map[string]any{"srv0": site("127.0.0.1:443")}, "127.0.0.1:80"},
		{"redirects off", nil, map[string]any{"srv0": func() map[string]any {
			s := site(":443")
			s["automatic_https"] = map[string]any{"disable_redirects": true}
			return s
		}()}, ""},
		{"automatic https off", nil, map[string]any{"srv0": func() map[string]any {
			s := site(":443")
			s["automatic_https"] = map[string]any{"disable": true}
			return s
		}()}, ""},
		{"no host", nil, map[string]any{"srv0": map[string]any{"listen": []any{":443"}}}, ""},
		{"unix socket", nil, map[string]any{"srv0": site("unix//run/x.sock")}, ""},
	}
	for _, c := range cases {
		h := c.http
		if h == nil {
			h = map[string]any{}
		}
		if got := strings.Join(redirectListeners(h, c.servers), " "); got != c.want {
			t.Errorf("%s: %q", c.name, got)
		}
	}
}

func TestExposeServerHeaders(t *testing.T) {
	dir := embedded_caddy.Dir(t)
	cf := embedded_caddy.WriteFile(t, dir, "Caddyfile", "http://app.example.test {\n\tschild\n\trespond ok\n}\n")
	for expose, want := range map[bool]bool{false: true, true: false} {
		ing, err := PrepareIngress(IngressOptions{Caddyfile: cf, DefaultStorage: filepath.Join(dir, "caddy"), ExposeServerHeaders: expose})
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
	ing, err := PrepareIngress(IngressOptions{Caddyfile: cf, DefaultStorage: filepath.Join(dir, "caddy")})
	if err != nil {
		t.Fatal(err)
	}
	if err := ValidateIngress(ing); err != nil {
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

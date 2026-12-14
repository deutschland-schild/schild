package routes

import (
	"strings"
	"testing"
)

func boolp(v bool) *bool { return &v }

func TestValidateAndRender(t *testing.T) {
	r := Route{
		ID:                  "shop-example",
		Hosts:               []string{"shop.example", "www.shop.example"},
		Upstreams:           []string{"https://10.0.1.12:8443"},
		TLS:                 TLSOnDemand,
		UpstreamTLSInsecure: true,
		HealthURI:           "/healthz",
	}
	if err := r.Validate(); err != nil {
		t.Fatalf("valid route rejected: %v", err)
	}
	got := RenderCaddyfile([]Route{r})
	for _, want := range []string{
		"# schild-route: shop-example",
		"shop.example, www.shop.example {",
		"on_demand",
		"\tschild\n",
		"reverse_proxy https://10.0.1.12:8443 {",
		"header_up X-Real-IP {remote_host}",
		"health_uri /healthz",
		"tls_insecure_skip_verify",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("rendered Caddyfile missing %q:\n%s", want, got)
		}
	}
}

func TestValidateRejectsInjectionAndConflicts(t *testing.T) {
	bad := []Route{
		{ID: "Bad_ID", Hosts: []string{"a.example"}, Upstreams: []string{"http://127.0.0.1:8080"}},
		{ID: "ok", Hosts: []string{"a.example {\n}"}, Upstreams: []string{"http://127.0.0.1:8080"}},
		{ID: "ok", Hosts: []string{"a.example"}, Upstreams: []string{"http://127.0.0.1:8080 {\n}"}},
		{ID: "ok", Hosts: []string{"a.example"}, Upstreams: []string{"ftp://127.0.0.1"}},
		{ID: "ok", Hosts: []string{"a.example"}, Upstreams: []string{"http://127.0.0.1:8080"}, TLS: "custom"},
		{ID: "ok", Hosts: []string{"a.example"}, Upstreams: []string{"http://127.0.0.1:8080"}, HealthURI: "/ok {evil}"},
	}
	for i, r := range bad {
		if err := r.Validate(); err == nil {
			t.Errorf("case %d: expected validation error for %+v", i, r)
		}
	}

	err := CheckHostConflicts([]Route{
		{ID: "a", Hosts: []string{"shared.example"}, Upstreams: []string{"http://10.0.0.1:80"}},
		{ID: "b", Hosts: []string{"shared.example"}, Upstreams: []string{"http://10.0.0.2:80"}},
	})
	if err == nil {
		t.Fatal("expected host conflict error")
	}
}

func TestRenderOptionsOff(t *testing.T) {
	r := Route{
		ID:            "plain",
		Hosts:         []string{"plain.example:8080"},
		Upstreams:     []string{"http://127.0.0.1:9000"},
		Schild:        boolp(false),
		TLS:           TLSOff,
		PreserveHost:  boolp(false),
		ForwardRealIP: boolp(false),
	}
	if err := r.Validate(); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	got := RenderCaddyfile([]Route{r})
	if strings.Contains(got, "\tschild\n") {
		t.Errorf("expected no schild directive:\n%s", got)
	}
	if strings.Contains(got, "X-Real-IP") {
		t.Errorf("expected no X-Real-IP header:\n%s", got)
	}
	if !strings.Contains(got, "http://plain.example:8080 {") {
		t.Errorf("expected http:// prefix for tls=off:\n%s", got)
	}
	if !strings.Contains(got, "header_up Host {upstream_hostport}") {
		t.Errorf("expected Host override when preserve_host=false:\n%s", got)
	}
}

// The rule of an upstream is written out (contracts/cluster.md, section
// 4a), so that a reader in another language decides the same.
func TestUpstreamRule(t *testing.T) {
	route := func(u string) Route {
		return Route{ID: "ok", Hosts: []string{"a.example"}, Upstreams: []string{u}}
	}
	for _, u := range []string{
		"http://10.0.0.5:8080", "https://backend-1.internal", "HTTP://app_server", "HttpS://APP.internal:443",
		"http://[fd00::12]:8080", "http://[::ffff:10.0.0.5]", "http://h:0", "http://" + strings.Repeat("a", 243) + ":65535", "https://" + strings.Repeat("a", 248),
	} {
		if err := route(u).Validate(); err != nil {
			t.Errorf("%q refused: %v", u, err)
		}
	}
	for _, u := range []string{
		"", "10.0.0.5:8080", "ftp://10.0.0.5", "http:/10.0.0.5", "http://", "http://h/", "http://h/x", "http://h?", "http://h?x=1", "http://u@h", "http://@h",
		"http://h:", "http://h:http", "http://h:123456", "http://fd00::12:8080", "http://[fd00::12", "http://[1.2]", "http://[::::]", "http://[10.0.0.5]",
		"http://[fe80::1%25eth0]", "http://a~b", "http://a!b", "http://bücher.example", "http://h%C3%BC", "http://h\n", "http://h x", "http://{env.X}",
		"http://" + strings.Repeat("a", 254),
		// The form allows a name of 253 bytes; the whole upstream has at
		// most MaxUpstreamLen bytes, which is checked first.
		"http://" + strings.Repeat("a", 253) + ":65535", "http://" + strings.Repeat("a", 250), "https://" + strings.Repeat("a", 249), "http://" + strings.Repeat("a", 244) + ":65535",
	} {
		if err := route(u).Validate(); err == nil {
			t.Errorf("%q taken", u)
		}
	}
}

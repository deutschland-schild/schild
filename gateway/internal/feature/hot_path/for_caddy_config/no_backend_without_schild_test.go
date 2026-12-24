package for_caddy_config_test

import (
	"testing"

	"github.com/deutschland-schild/schild/gateway/internal/apptest/embedded_caddy"
	"github.com/deutschland-schild/schild/gateway/internal/core/caddy_config"
	_ "github.com/deutschland-schild/schild/gateway/internal/feature/hot_path/caddymodule" // the directive schild
	"github.com/deutschland-schild/schild/gateway/internal/feature/hot_path/for_caddy_config"
)

func adapt(t *testing.T, caddyfile string) []byte {
	t.Helper()
	p := embedded_caddy.WriteFile(t, t.TempDir(), "Caddyfile", caddyfile)
	b, _, err := caddy_config.ReadCaddyfile(p)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestCheckConfig(t *testing.T) {
	cases := []struct {
		name      string
		caddyfile string
		errs      int
		warns     int
	}{
		{"protected", "http://a.example.test {\n\tschild\n\treverse_proxy 127.0.0.1:9\n}\n", 0, 0},
		{"snippet", "(schild) {\n\tschild\n}\nhttp://a.example.test, http://www.a.example.test {\n\timport schild\n\treverse_proxy 127.0.0.1:9\n}\n", 0, 0},
		{"no schild", "http://a.example.test {\n\treverse_proxy 127.0.0.1:9\n}\n", 1, 0},
		{"empty snippet (rollback Caddyfile)", "(schild) {\n}\nhttp://a.example.test {\n\timport schild\n\treverse_proxy 127.0.0.1:9\n}\n", 1, 0},
		{"php_fastcgi", "http://a.example.test {\n\troot * /srv\n\tphp_fastcgi 127.0.0.1:9000\n}\n", 1, 0},
		{"schild off", "http://a.example.test {\n\tschild off\n\treverse_proxy 127.0.0.1:9\n}\n", 0, 0},
		{"schild off, wildcard", "http://*.a.example.test {\n\treverse_proxy 127.0.0.1:9\n\tschild off\n}\n", 0, 0},
		{"schild off is for its own block only", "http://*.a.example.test {\n\tschild off\n\treverse_proxy 127.0.0.1:9\n}\nhttp://x.a.example.test {\n\treverse_proxy 127.0.0.1:9\n}\n", 1, 0},
		{"schild off, two hosts", "http://a.example.test, http://b.example.test {\n\tschild off\n\treverse_proxy 127.0.0.1:9\n}\n", 0, 0},
		{"schild off and schild", "http://a.example.test {\n\tschild\n\tschild off\n\treverse_proxy 127.0.0.1:9\n}\n", 1, 0},
		{"schild off, schild in a handle", "http://a.example.test {\n\tschild off\n\thandle /api/* {\n\t\tschild\n\t\treverse_proxy 127.0.0.1:9\n\t}\n\treverse_proxy 127.0.0.1:9\n}\n", 1, 0},
		{"schild off in a route block", "http://a.example.test {\n\troute {\n\t\tschild off\n\t\treverse_proxy 127.0.0.1:9\n\t}\n}\n", 0, 0},
		{"schild off in a snippet", "(open) {\n\tschild off\n}\nhttp://a.example.test {\n\timport open\n\treverse_proxy 127.0.0.1:9\n}\n", 0, 0},
		{"schild off with a matcher", "http://a.example.test {\n\tschild /open/* off\n\treverse_proxy 127.0.0.1:9\n}\n", 1, 0},
		{"schild off in one handle", "http://a.example.test {\n\thandle /open/* {\n\t\tschild off\n\t\treverse_proxy 127.0.0.1:9\n\t}\n\thandle {\n\t\tschild\n\t\treverse_proxy 127.0.0.1:9\n\t}\n}\n", 1, 0},
		{"schild off, handle_errors proxies", "http://a.example.test {\n\tschild off\n\treverse_proxy 127.0.0.1:9\n\thandle_errors {\n\t\treverse_proxy 127.0.0.1:9\n\t}\n}\n", 0, 0},
		{"schild off in handle_errors of a site with schild", "http://a.example.test {\n\tschild\n\treverse_proxy 127.0.0.1:9\n\thandle_errors {\n\t\tschild off\n\t\treverse_proxy 127.0.0.1:9\n\t}\n}\n", 1, 0},
		{"schild off, files", "http://static.example.test {\n\tschild off\n\troot * /srv\n\tfile_server\n}\n", 0, 0},
		{"schild off, catch-all site", ":8080 {\n\tschild off\n\thandle /a/* {\n\t\treverse_proxy 127.0.0.1:9\n\t}\n\treverse_proxy 127.0.0.1:9\n\thandle_errors 502 {\n\t\treverse_proxy 127.0.0.1:9\n\t}\n}\n", 0, 0},
		{"schild off with a matcher, catch-all site", ":8080 {\n\tschild /a/* off\n\treverse_proxy 127.0.0.1:9\n}\n", 2, 0},
		{"schild off in the last handle, catch-all site", ":8080 {\n\thandle /a/* {\n\t\treverse_proxy 127.0.0.1:9\n\t}\n\thandle {\n\t\tschild off\n\t\treverse_proxy 127.0.0.1:9\n\t}\n}\n", 2, 0},
		{"file_server only", "http://static.example.test {\n\troot * /srv\n\tfile_server\n}\n", 0, 1},
		{"redirect only", "http://example.test {\n\tredir https://www.example.test{uri}\n}\n", 0, 0},
		{"two sites, one without", "http://a.example.test {\n\tschild\n\treverse_proxy 127.0.0.1:9\n}\nhttp://b.example.test {\n\treverse_proxy 127.0.0.1:10\n}\n", 1, 0},
		{"catch-all site", ":8080 {\n\treverse_proxy 127.0.0.1:9\n}\n", 1, 0},
		{"proxy in route before schild", "http://a.example.test {\n\troute {\n\t\treverse_proxy /early/* 127.0.0.1:9\n\t\tschild\n\t\treverse_proxy 127.0.0.1:9\n\t}\n}\n", 1, 0},
		{"schild inside route first", "http://a.example.test {\n\troute {\n\t\tschild\n\t\treverse_proxy 127.0.0.1:9\n\t}\n}\n", 0, 0},
		{"schild only in one handle", "http://a.example.test {\n\thandle /api/* {\n\t\tschild\n\t\treverse_proxy 127.0.0.1:9\n\t}\n\thandle {\n\t\treverse_proxy 127.0.0.1:10\n\t}\n}\n", 1, 0},
		{"handle_errors proxy without schild", "http://a.example.test {\n\trespond 404\n\thandle_errors {\n\t\treverse_proxy 127.0.0.1:9\n\t}\n}\n", 1, 0},
		{"handle_errors proxy, schild only in the site", "http://a.example.test {\n\tschild\n\treverse_proxy 127.0.0.1:9\n\thandle_errors {\n\t\treverse_proxy 127.0.0.1:9\n\t}\n}\n", 1, 0},
		{"handle_errors proxy with schild inside", "http://a.example.test {\n\tschild\n\treverse_proxy 127.0.0.1:9\n\thandle_errors {\n\t\tschild\n\t\treverse_proxy 127.0.0.1:9\n\t}\n}\n", 0, 0},
		{"named route", "&(app) {\n\treverse_proxy 127.0.0.1:9\n}\nhttp://a.example.test {\n\tinvoke app\n}\nhttp://b.example.test {\n\tschild\n\tinvoke app\n}\n", 1, 0},
		{"forward_auth before schild is fine", "http://a.example.test {\n\tschild\n\tforward_auth 127.0.0.1:9 {\n\t\turi /auth\n\t}\n\treverse_proxy 127.0.0.1:9\n}\n", 0, 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c, err := for_caddy_config.CheckConfig(adapt(t, tc.caddyfile))
			if err != nil {
				t.Fatal(err)
			}
			if len(c.Errors) != tc.errs || len(c.Warnings) != tc.warns {
				t.Fatalf("errors %d (want %d), warnings %d (want %d): %+v", len(c.Errors), tc.errs, len(c.Warnings), tc.warns, c)
			}
		})
	}
	if c, _ := for_caddy_config.CheckConfig([]byte(`{"apps":{}}`)); c.Err() == nil {
		t.Fatal("config without sites accepted")
	}
}

// `schild off` gets the same verdict in a site block with a host and in one without, which
// Caddy's adapter puts on its server as the routes of its directives.
func TestSchildOffWithoutAHost(t *testing.T) {
	const proxy = "\treverse_proxy 127.0.0.1:9\n"
	for _, tc := range []struct {
		name, body string
		refused    bool
	}{
		{"in the whole block", "\tschild off\n" + proxy, false},
		{"in the whole block, with handles", "\tschild off\n\thandle /a/* {\n" + proxy + "\t}\n\thandle {\n" + proxy + "\t}\n", false},
		{"in the only handle", "\thandle {\n\t\tschild off\n" + proxy + "\t}\n", false},
		{"in the last handle", "\thandle /a/* {\n" + proxy + "\t}\n\thandle {\n\t\tschild off\n" + proxy + "\t}\n", true},
		{"in the last handle, for files", "\thandle /a/* {\n" + proxy + "\t}\n\thandle {\n\t\tschild off\n\t\tfile_server\n\t}\n", true},
		{"in the last handle_path", "\thandle /a/* {\n" + proxy + "\t}\n\thandle_path /* {\n\t\tschild off\n" + proxy + "\t}\n", true},
		{"in a named route of the last handle", "\thandle /a/* {\n" + proxy + "\t}\n\thandle {\n\t\tinvoke open\n" + proxy + "\t}\n", true},
		{"in a named route for the whole block", "\troute {\n\t\tinvoke open\n" + proxy + "\t}\n", false},
		{"in every handle", "\thandle /a/* {\n\t\tschild off\n" + proxy + "\t}\n\thandle {\n\t\tschild off\n" + proxy + "\t}\n", true},
		{"with a matcher", "\tschild /a/* off\n" + proxy, true},
		{"for the whole block and in a handle", "\tschild off\n\thandle /a/* {\n\t\tschild off\n" + proxy + "\t}\n", true},
		{"in a handle of handle_errors", "\tschild off\n" + proxy + "\thandle_errors {\n\t\thandle /a/* {\n" + proxy + "\t\t}\n\t\thandle {\n\t\t\tschild off\n" + proxy + "\t\t}\n\t}\n", true},
		{"in handle_errors for one status", "\tschild off\n" + proxy + "\thandle_errors 502 {\n\t\tschild off\n" + proxy + "\t}\n", true},
		{"in handle_errors too", "\tschild off\n" + proxy + "\thandle_errors {\n\t\tschild off\n" + proxy + "\t}\n", false},
	} {
		for _, address := range []string{"http://a.example.test", ":8080", ":8080, :8081"} {
			t.Run(tc.name+" "+address, func(t *testing.T) {
				c, err := for_caddy_config.CheckConfig(adapt(t, "&(open) {\n\tschild off\n}\n"+address+" {\n"+tc.body+"}\n"))
				if err != nil {
					t.Fatal(err)
				}
				if (len(c.Errors) > 0) != tc.refused {
					t.Errorf("refused is to be %v, errors: %q", tc.refused, c.Errors)
				}
			})
		}
	}
}

func TestTrustedProxiesWarning(t *testing.T) {
	const site = "http://a.example.test {\n\tschild\n\treverse_proxy 127.0.0.1:9\n}\n"
	plain := adapt(t, site)
	withProxies := adapt(t, "{\n\tservers {\n\t\ttrusted_proxies static 192.0.2.0/24\n\t}\n}\n"+site)
	if for_caddy_config.TrustedProxiesWarning(plain, []string{"127.0.0.1/32", "::1/128"}) != "" {
		t.Error("warning for the loopback default")
	}
	if for_caddy_config.TrustedProxiesWarning(plain, []string{"192.0.2.0/24"}) == "" {
		t.Error("no warning for a proxy Caddy does not know")
	}
	if for_caddy_config.TrustedProxiesWarning(withProxies, []string{"192.0.2.0/24"}) != "" {
		t.Error("warning although the Caddyfile sets trusted_proxies")
	}
}

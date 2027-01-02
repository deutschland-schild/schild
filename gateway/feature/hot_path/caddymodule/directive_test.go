package caddymodule

import (
	"strings"
	"testing"

	"github.com/deutschland-schild/schild/gateway/feature/hot_path/internal/no_backend_without_schild"
	"github.com/deutschland-schild/schild/gateway/internal/apptest/embedded_caddy"
	"github.com/deutschland-schild/schild/gateway/internal/core/caddy_config"
	"github.com/deutschland-schild/schild/gateway/internal/core/caddy_config/site_routes"
)

func TestDirectiveOrder(t *testing.T) {
	// Written after reverse_proxy and file_server, sorted before them all.
	b := adapt(t, `
http://a.example.test {
	reverse_proxy 127.0.0.1:9
	handle /files/* {
		file_server
	}
	redir /old /new
	rewrite /x /y
	basic_auth /admin/* {
		admin $2a$14$Zkx19XLiW6VYouLHR5NmfOFU0z2GTNmpkT/5qqR7hx4IjWJPDhjvG
	}
	schild
}`)
	s := string(b)
	i := strings.Index(s, `"handler":"schild"`)
	if i < 0 {
		t.Fatalf("no schild handler: %s", s)
	}
	for _, h := range []string{"reverse_proxy", "file_server", "static_response", "rewrite", "authentication", "subroute\",\"routes\":[{\"handle\":[{\"handler\":\"file_server"} {
		if j := strings.Index(s, `"handler":"`+h); j >= 0 && j < i {
			t.Errorf("%s before schild: %s", h, s)
		}
	}
	c, err := no_backend_without_schild.CheckConfig(b)
	if err != nil || c.Err() != nil {
		t.Fatalf("check: %+v %v", c, err)
	}
	if sites, err := site_routes.Read(b); err != nil || !sites[0].Schild {
		t.Fatalf("sites: %+v %v", sites, err)
	}
}

func TestDirectiveSyntax(t *testing.T) {
	for _, bad := range []string{"schild on", "schild {\n\t\tmode observe\n\t}",
		"schild {\n\t\twaf {\n\t\t}\n\t}", "schild {\n\t\twaf {\n\t\t\tcrs\n\t\t}\n\t}", "schild {\n\t\twaf {\n\t\t\tcrs loud\n\t\t}\n\t}",
		"schild {\n\t\twaf {\n\t\t\tcrs off\n\t\t\tcrs block\n\t\t}\n\t}", "schild {\n\t\twaf {\n\t\t\tother off\n\t\t}\n\t}",
		"schild {\n\t\tlabel\n\t}", "schild {\n\t\tlabel \"\"\n\t}", "schild {\n\t\tlabel Shop Zwei\n\t}", "schild {\n\t\tlabel \"Shop \"\n\t}", "schild {\n\t\tlabel a\n\t\tlabel b\n\t}"} {
		p := embedded_caddy.WriteFile(t, t.TempDir(), "Caddyfile", "http://a.example.test {\n\t"+bad+"\n\treverse_proxy 127.0.0.1:9\n}\n")
		if _, _, err := caddy_config.ReadCaddyfile(p); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	// A matcher is allowed (every handler directive takes one) but does not
	// protect the whole site.
	b := adapt(t, "http://a.example.test {\n\tschild /api/*\n\treverse_proxy 127.0.0.1:9\n}\n")
	c, _ := no_backend_without_schild.CheckConfig(b)
	if c.Err() == nil {
		t.Fatal("schild with a matcher in front of an unconditional reverse_proxy accepted")
	}
}

func adapt(t *testing.T, caddyfile string) []byte {
	t.Helper()
	p := embedded_caddy.WriteFile(t, t.TempDir(), "Caddyfile", caddyfile)
	b, _, err := caddy_config.ReadCaddyfile(p)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

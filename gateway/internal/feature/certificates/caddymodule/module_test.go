package caddymodule

import (
	"fmt"
	"os"
	"strings"
	"testing"

	_ "github.com/caddy-dns/hetzner/v2"
	"github.com/deutschland-schild/schild/gateway/internal/apptest/embedded_caddy"
	"github.com/deutschland-schild/schild/gateway/internal/core/caddy_config"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	_ "github.com/deutschland-schild/schild/gateway/internal/feature/hot_path/caddymodule" // the directive schild
)

const (
	// TEST ONLY: no Hetzner token looks like this.
	testToken       = "TEST-ONLY-hetzner-token"
	hetznerTokenEnv = "LIBDNS_HETZNER_TOKEN"
)

// checked is the config of a Caddyfile for a gateway with this module alone.
func checked(caddyfile, dataDir string) (*caddy_config.Ingress, error) {
	n, err := caddy_config.ConfigFor{Caddyfile: caddyfile, DataDir: dataDir, Loaded: map[string]modules.SchildServiceFactory{"schild.certificates": new(CertificatesServiceFactory)}}.CheckCaddyfile(nil, nil)
	return n.Ingress, err
}

func adapt(t *testing.T, caddyfile string) []byte {
	t.Helper()
	cfg, _, err := caddy_config.ReadCaddyfile(embedded_caddy.WriteFile(t, t.TempDir(), "Caddyfile", caddyfile))
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

// warningsOf checks cfg on its own. Next to a config that runs it warns of nothing: the
// command has done so.
func warningsOf(t *testing.T, cfg []byte) []string {
	t.Helper()
	if again, err := new(CertificatesServiceFactory).CheckCaddyConfig(cfg, cfg, modules.CaddyConfigFor{}); len(again) != 0 || err != nil {
		t.Errorf("next to a running config: %q %v", again, err)
	}
	warnings, err := new(CertificatesServiceFactory).CheckCaddyConfig(cfg, nil, modules.CaddyConfigFor{})
	if err != nil {
		t.Fatal(err)
	}
	return warnings
}

// Caddy's ACME server is the only path of the gateway to go-jose v3, which
// has known flaws and no fixed v3 release; a gateway issues no certificates,
// so the directive is refused wherever it stands.
func TestRefusesACMEServer(t *testing.T) {
	dir := embedded_caddy.Dir(t)
	for name, body := range map[string]string{
		"site":     "https://ca.example.test {\n\tacme_server\n}\n",
		"handle":   "https://ca.example.test {\n\tschild\n\thandle /acme/* {\n\t\tacme_server\n\t}\n\treverse_proxy 127.0.0.1:9\n}\n",
		"subroute": "https://ca.example.test {\n\troute {\n\t\tschild\n\t\tacme_server\n\t}\n}\n",
	} {
		p := embedded_caddy.WriteFile(t, dir, "Caddyfile-"+name, body)
		if _, err := checked(p, dir); err == nil || !strings.Contains(err.Error(), "acme_server") {
			t.Errorf("%s: acme_server accepted: %v", name, err)
		}
	}
	// tls internal (Caddy's local CA for its own sites) stays available.
	p := embedded_caddy.WriteFile(t, dir, "Caddyfile-internal", "https://a.example.test {\n\ttls internal\n\tschild\n\treverse_proxy 127.0.0.1:9\n}\n")
	if _, err := checked(p, dir); err != nil {
		t.Fatalf("tls internal refused: %v", err)
	}
}

func TestDNSTokenProblems(t *testing.T) {
	dir := t.TempDir()
	good := embedded_caddy.WriteFile(t, dir, "good", testToken+"\n")
	empty := embedded_caddy.WriteFile(t, dir, "empty", "\n")
	spaced := embedded_caddy.WriteFile(t, dir, "spaced", testToken+" \n")
	locked := embedded_caddy.WriteFile(t, dir, "locked", testToken)
	if err := os.Chmod(locked, 0); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SCHILD_TEST_HETZNER", testToken)
	t.Setenv(hetznerTokenEnv, "")
	cases := []struct {
		name, token, want string
		root              bool // means nothing for root
	}{
		{name: "file", token: "{file." + good + "}"},
		{name: "environment", token: "{env.SCHILD_TEST_HETZNER}"},
		{name: "in the Caddyfile", token: testToken},
		{name: "file missing", token: "{file." + dir + "/none}", want: "is empty"},
		{name: "file empty", token: "{file." + empty + "}", want: "is empty"},
		{name: "file not readable", token: "{file." + locked + "}", want: "is empty", root: true},
		{name: "variable not set", token: "{env.SCHILD_TEST_HETZNER_NONE}", want: "is empty"},
		{name: "space behind it", token: "{file." + spaced + "}", want: "a space or a line break"},
	}
	places := map[string]string{
		"site":   "*.example.test {\n\ttls {\n\t\tdns hetzner %s\n\t}\n\tschild\n\treverse_proxy 127.0.0.1:9\n}\n",
		"global": "{\n\tacme_dns hetzner %s\n}\n*.example.test {\n\tschild\n\treverse_proxy 127.0.0.1:9\n}\n",
		"dns":    "{\n\tdns hetzner %s\n}\n*.example.test {\n\ttls {\n\t\tdns\n\t}\n\tschild\n\treverse_proxy 127.0.0.1:9\n}\n",
	}
	for _, c := range cases {
		for place, body := range places {
			t.Run(c.name+" "+place, func(t *testing.T) {
				if c.root && os.Geteuid() == 0 {
					t.Skip("root reads everything")
				}
				got := strings.Join(warningsOf(t, adapt(t, fmt.Sprintf(body, c.token))), "; ")
				if c.want == "" && got != "" || !strings.Contains(got, c.want) {
					t.Fatalf("got %q, want %q", got, c.want)
				}
				if strings.Contains(got, testToken) {
					t.Fatalf("the token is in %q", got)
				}
			})
		}
	}
	t.Run("the module's own variable", func(t *testing.T) {
		t.Setenv(hetznerTokenEnv, testToken)
		if got := warningsOf(t, adapt(t, fmt.Sprintf(places["site"], "{env.SCHILD_TEST_HETZNER_NONE}"))); len(got) != 0 {
			t.Fatalf("got %v", got)
		}
	})
	t.Run("no provider", func(t *testing.T) {
		if got := warningsOf(t, adapt(t, "example.test {\n\tschild\n\treverse_proxy 127.0.0.1:9\n}\n")); len(got) != 0 {
			t.Fatalf("got %v", got)
		}
	})
}

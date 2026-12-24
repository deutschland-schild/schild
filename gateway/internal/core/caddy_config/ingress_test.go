package caddy_config

import (
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/deutschland-schild/schild/gateway/internal/apptest/testport"
)

// caddyDir is t.TempDir for tests that load Caddy with a storage folder
// in it: Caddy's TLS app cleans its storage in a goroutine that Stop does
// not wait for, and it may still hold a lock file in the folder while the
// test ends (TempDir cleanup: "directory not empty", evening measurement
// 2026-10-29 6). The cleanup retries the removal for a few seconds.
func caddyDir(t testing.TB) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "schild-caddymod-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		var err error
		for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
			if err = os.RemoveAll(dir); err == nil {
				return
			}
		}
		t.Errorf("remove %s: %v", dir, err)
	})
	return dir
}

func writeFile(t testing.TB, dir, name, body string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func adapt(t *testing.T, caddyfile string) []byte {
	t.Helper()
	p := writeFile(t, t.TempDir(), "Caddyfile", caddyfile)
	b, _, err := ReadCaddyfile(p)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func port(addr string) string {
	_, p, _ := net.SplitHostPort(addr)
	return p
}

func TestCheckConfig(t *testing.T) {
	cases := []struct {
		name        string
		caddyfile   string
		unprotected []string
		errs        int
		warns       int
	}{
		{"protected", "http://a.example.test {\n\tschild\n\treverse_proxy 127.0.0.1:9\n}\n", nil, 0, 0},
		{"snippet", "(schild) {\n\tschild\n}\nhttp://a.example.test, http://www.a.example.test {\n\timport schild\n\treverse_proxy 127.0.0.1:9\n}\n", nil, 0, 0},
		{"no schild", "http://a.example.test {\n\treverse_proxy 127.0.0.1:9\n}\n", nil, 1, 0},
		{"empty snippet (rollback Caddyfile)", "(schild) {\n}\nhttp://a.example.test {\n\timport schild\n\treverse_proxy 127.0.0.1:9\n}\n", nil, 1, 0},
		{"php_fastcgi", "http://a.example.test {\n\troot * /srv\n\tphp_fastcgi 127.0.0.1:9000\n}\n", nil, 1, 0},
		{"listed", "http://a.example.test {\n\treverse_proxy 127.0.0.1:9\n}\n", []string{"a.example.test"}, 0, 0},
		{"listed wildcard", "http://x.a.example.test {\n\treverse_proxy 127.0.0.1:9\n}\n", []string{"*.a.example.test"}, 0, 0},
		{"wildcard is one label", "http://y.x.a.example.test {\n\treverse_proxy 127.0.0.1:9\n}\n", []string{"*.a.example.test"}, 1, 1},
		{"one of two hosts listed", "http://a.example.test, http://b.example.test {\n\treverse_proxy 127.0.0.1:9\n}\n", []string{"a.example.test"}, 1, 1},
		{"unused listing", "http://a.example.test {\n\tschild\n\treverse_proxy 127.0.0.1:9\n}\n", []string{"old.example.test"}, 0, 1},
		{"file_server only", "http://static.example.test {\n\troot * /srv\n\tfile_server\n}\n", nil, 0, 1},
		{"redirect only", "http://example.test {\n\tredir https://www.example.test{uri}\n}\n", nil, 0, 0},
		{"two sites, one without", "http://a.example.test {\n\tschild\n\treverse_proxy 127.0.0.1:9\n}\nhttp://b.example.test {\n\treverse_proxy 127.0.0.1:10\n}\n", nil, 1, 0},
		{"catch-all site", ":8080 {\n\treverse_proxy 127.0.0.1:9\n}\n", nil, 1, 0},
		{"proxy in route before schild", "http://a.example.test {\n\troute {\n\t\treverse_proxy /early/* 127.0.0.1:9\n\t\tschild\n\t\treverse_proxy 127.0.0.1:9\n\t}\n}\n", nil, 1, 0},
		{"schild inside route first", "http://a.example.test {\n\troute {\n\t\tschild\n\t\treverse_proxy 127.0.0.1:9\n\t}\n}\n", nil, 0, 0},
		{"schild only in one handle", "http://a.example.test {\n\thandle /api/* {\n\t\tschild\n\t\treverse_proxy 127.0.0.1:9\n\t}\n\thandle {\n\t\treverse_proxy 127.0.0.1:10\n\t}\n}\n", nil, 1, 0},
		{"handle_errors proxy without schild", "http://a.example.test {\n\trespond 404\n\thandle_errors {\n\t\treverse_proxy 127.0.0.1:9\n\t}\n}\n", nil, 1, 0},
		{"handle_errors proxy, schild only in the site", "http://a.example.test {\n\tschild\n\treverse_proxy 127.0.0.1:9\n\thandle_errors {\n\t\treverse_proxy 127.0.0.1:9\n\t}\n}\n", nil, 1, 0},
		{"handle_errors proxy with schild inside", "http://a.example.test {\n\tschild\n\treverse_proxy 127.0.0.1:9\n\thandle_errors {\n\t\tschild\n\t\treverse_proxy 127.0.0.1:9\n\t}\n}\n", nil, 0, 0},
		{"named route", "&(app) {\n\treverse_proxy 127.0.0.1:9\n}\nhttp://a.example.test {\n\tinvoke app\n}\nhttp://b.example.test {\n\tschild\n\tinvoke app\n}\n", nil, 1, 0},
		{"forward_auth before schild is fine", "http://a.example.test {\n\tschild\n\tforward_auth 127.0.0.1:9 {\n\t\turi /auth\n\t}\n\treverse_proxy 127.0.0.1:9\n}\n", nil, 0, 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c, err := CheckConfig(adapt(t, tc.caddyfile), tc.unprotected)
			if err != nil {
				t.Fatal(err)
			}
			if len(c.Errors) != tc.errs || len(c.Warnings) != tc.warns {
				t.Fatalf("errors %d (want %d), warnings %d (want %d): %+v", len(c.Errors), tc.errs, len(c.Warnings), tc.warns, c)
			}
		})
	}
	if c, _ := CheckConfig([]byte(`{"apps":{}}`), nil); c.Err() == nil {
		t.Fatal("config without sites accepted")
	}
}

func TestTrustedProxiesWarning(t *testing.T) {
	const site = "http://a.example.test {\n\tschild\n\treverse_proxy 127.0.0.1:9\n}\n"
	plain := adapt(t, site)
	withProxies := adapt(t, "{\n\tservers {\n\t\ttrusted_proxies static 192.0.2.0/24\n\t}\n}\n"+site)
	if trustedProxiesWarning(plain, []string{"127.0.0.1/32", "::1/128"}) != "" {
		t.Error("warning for the loopback default")
	}
	if trustedProxiesWarning(plain, []string{"192.0.2.0/24"}) == "" {
		t.Error("no warning for a proxy Caddy does not know")
	}
	if trustedProxiesWarning(withProxies, []string{"192.0.2.0/24"}) != "" {
		t.Error("warning although the Caddyfile sets trusted_proxies")
	}
}

func TestPrepareIngress(t *testing.T) {
	dir := caddyDir(t)
	p := writeFile(t, dir, "Caddyfile", "{\n\tadmin localhost:2019\n\tstorage file_system /var/lib/caddy-old\n}\nhttp://a.example.test {\n\timport sites/*.caddy\n\treverse_proxy 127.0.0.1:9\n}\n")
	writeFile(t, dir, "sites/schild.caddy", "schild\n")
	ing, err := PrepareIngress(IngressOptions{Caddyfile: p, Storage: "/data/caddy", DefaultStorage: "/var/lib/schild/caddy"})
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	_ = json.Unmarshal(ing.JSON, &m)
	if a := m["admin"].(map[string]any); a["disabled"] != true {
		t.Fatalf("admin: %v", a)
	}
	if st := m["storage"].(map[string]any); st["root"] != "/data/caddy" || ing.StorageRoot != "/data/caddy" {
		t.Fatalf("storage: %v", st)
	}
	if len(ing.Check.Warnings) < 2 {
		t.Fatalf("expected warnings for admin and storage: %v", ing.Check.Warnings)
	}
	// Without ingress.storage the Caddyfile's storage stays; without both the default.
	ing, err = PrepareIngress(IngressOptions{Caddyfile: p, DefaultStorage: "/var/lib/schild/caddy"})
	if err != nil || ing.StorageRoot != "/var/lib/caddy-old" {
		t.Fatalf("caddyfile storage: %v %v", ing, err)
	}
	p2 := writeFile(t, dir, "Caddyfile2", "http://a.example.test {\n\tschild\n\treverse_proxy 127.0.0.1:9\n}\n")
	ing, err = PrepareIngress(IngressOptions{Caddyfile: p2, DefaultStorage: "/var/lib/schild/caddy"})
	if err != nil || ing.StorageRoot != "/var/lib/schild/caddy" {
		t.Fatalf("default storage: %v %v", ing, err)
	}
	// automatic HTTPS and the storage checks stay as the Caddyfile says.
	if strings.Contains(string(ing.JSON), "disable_storage_check") || strings.Contains(string(ing.JSON), `"automatic_https"`) {
		t.Fatalf("ingress config changed automatic HTTPS or storage checks: %s", ing.JSON)
	}
	p3 := writeFile(t, dir, "Caddyfile3", "http://a.example.test {\n\treverse_proxy 127.0.0.1:9\n}\n")
	if _, err := PrepareIngress(IngressOptions{Caddyfile: p3, DefaultStorage: "/x"}); err == nil || !strings.Contains(err.Error(), "without schild") {
		t.Fatalf("unprotected site: %v", err)
	}
	if _, err := PrepareIngress(IngressOptions{Caddyfile: filepath.Join(dir, "missing"), DefaultStorage: "/x"}); err == nil {
		t.Fatal("missing Caddyfile accepted")
	}
	if _, err := PrepareIngress(IngressOptions{Caddyfile: writeFile(t, dir, "Caddyfile4", "http://a.example.test {\n\tnot_a_directive\n}\n"), DefaultStorage: "/x"}); err == nil {
		t.Fatal("unknown directive accepted")
	}
}

// Every server refuses QUIC 0-RTT, also when the Caddyfile allows it: early
// data can be replayed.
func TestIngressRefusesEarlyData(t *testing.T) {
	dir := caddyDir(t)
	p := writeFile(t, dir, "Caddyfile", "{\n\tservers {\n\t\tprotocols h1 h2 h3\n\t}\n}\nhttps://a.example.test {\n\ttls internal\n\tschild\n\treverse_proxy 127.0.0.1:9\n}\nhttp://b.example.test:8081 {\n\tschild\n\treverse_proxy 127.0.0.1:9\n}\n")
	ing, err := PrepareIngress(IngressOptions{Caddyfile: p, DefaultStorage: "/var/lib/schild/caddy"})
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

// TestValidateIngress: validation provisions the config but has no side
// effects: no storage, no log file and no log directory (the writers are
// provisioned, not opened); a broken log writer is still refused.
func TestValidateIngress(t *testing.T) {
	dir := caddyDir(t)
	p := writeFile(t, dir, "Caddyfile", fmt.Sprintf("{\n\tlog {\n\t\toutput file %s\n\t}\n}\nhttp://a.example.test:%s {\n\tschild\n\tlog {\n\t\toutput file %s\n\t\tformat json\n\t}\n\treverse_proxy 127.0.0.1:9\n}\n",
		filepath.Join(dir, "global", "caddy.log"), port(testport.Free(t)), filepath.Join(dir, "sub", "access.log")))
	ing, err := PrepareIngress(IngressOptions{Caddyfile: p, DefaultStorage: filepath.Join(dir, "caddy")})
	if err != nil {
		t.Fatal(err)
	}
	if err := ValidateIngress(ing); err != nil {
		t.Fatal(err)
	}
	for _, n := range []string{"caddy", "sub", "global"} {
		if _, err := os.Stat(filepath.Join(dir, n)); err == nil {
			t.Fatalf("validation created %s", n)
		}
	}
	var m map[string]any
	if err := json.Unmarshal(ing.JSON, &m); err != nil {
		t.Fatal(err)
	}
	// The default log would print Caddy's JSON lines to stderr in the middle
	// of the report: it stays on stderr and shows errors only.
	quiet := map[string]any{"logging": map[string]any{"logs": map[string]any{"default": map[string]any{"writer": map[string]any{"output": "discard"}, "level": "DEBUG"}}}}
	quietDefaultLog(quiet)
	if def := quiet["logging"].(map[string]any)["logs"].(map[string]any)["default"].(map[string]any); def["level"] != "ERROR" || def["writer"] != nil {
		t.Fatalf("default log not quiet: %v", quiet)
	}
	empty := map[string]any{}
	quietDefaultLog(empty)
	if def := empty["logging"].(map[string]any)["logs"].(map[string]any)["default"].(map[string]any); def["level"] != "ERROR" {
		t.Fatalf("default log not quiet: %v", empty)
	}
	m["logging"].(map[string]any)["logs"].(map[string]any)["default"].(map[string]any)["writer"] = map[string]any{"output": "file", "filename": "x.log", "no_such_option": true}
	broken, _ := json.Marshal(m)
	// A read-only root file system has no writable temp directory: the
	// fallback directory (the data volume) takes it and is left clean.
	fallback := t.TempDir()
	t.Setenv("TMPDIR", filepath.Join(fallback, "missing"))
	if err := ValidateIngress(ing); err == nil || !strings.Contains(err.Error(), "no writable place") {
		t.Fatalf("no temp directory, no fallback: %v", err)
	}
	if err := ValidateIngress(ing, "", filepath.Join(fallback, "missing-too"), fallback); err != nil {
		t.Fatalf("fallback directory: %v", err)
	}
	if left, _ := os.ReadDir(fallback); len(left) != 0 {
		t.Fatalf("validation left %v in the fallback directory", left)
	}
	if err := ValidateIngress(&Ingress{JSON: broken}, fallback); err == nil || !strings.Contains(err.Error(), "no_such_option") {
		t.Fatalf("broken log writer: %v", err)
	}
	if _, err := os.Stat("x.log"); err == nil {
		t.Fatal("validation created x.log")
	}
}

// Caddy's ACME server is the only path of the gateway to go-jose v3, which
// has known flaws and no fixed v3 release; a gateway issues no certificates,
// so the directive is refused wherever it stands.
func TestPrepareIngressRefusesACMEServer(t *testing.T) {
	dir := caddyDir(t)
	for name, body := range map[string]string{
		"site":     "https://ca.example.test {\n\tacme_server\n}\n",
		"handle":   "https://ca.example.test {\n\tschild\n\thandle /acme/* {\n\t\tacme_server\n\t}\n\treverse_proxy 127.0.0.1:9\n}\n",
		"subroute": "https://ca.example.test {\n\troute {\n\t\tschild\n\t\tacme_server\n\t}\n}\n",
	} {
		p := writeFile(t, dir, "Caddyfile-"+name, body)
		if _, err := PrepareIngress(IngressOptions{Caddyfile: p, DefaultStorage: filepath.Join(dir, "caddy")}); err == nil || !strings.Contains(err.Error(), "acme_server") {
			t.Errorf("%s: acme_server accepted: %v", name, err)
		}
	}
	// tls internal (Caddy's local CA for its own sites) stays available.
	p := writeFile(t, dir, "Caddyfile-internal", "https://a.example.test {\n\ttls internal\n\tschild\n\treverse_proxy 127.0.0.1:9\n}\n")
	if _, err := PrepareIngress(IngressOptions{Caddyfile: p, DefaultStorage: filepath.Join(dir, "caddy")}); err != nil {
		t.Fatalf("tls internal refused: %v", err)
	}
}

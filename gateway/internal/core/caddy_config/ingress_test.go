package caddy_config

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/deutschland-schild/schild/contract/config"
	"github.com/deutschland-schild/schild/gateway/internal/apptest/embedded_caddy"
	"github.com/deutschland-schild/schild/gateway/internal/apptest/testport"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	hot_path "github.com/deutschland-schild/schild/gateway/internal/feature/hot_path/caddymodule"
)

func adapt(t *testing.T, caddyfile string) []byte {
	t.Helper()
	p := embedded_caddy.WriteFile(t, t.TempDir(), "Caddyfile", caddyfile)
	b, _, err := ReadCaddyfile(p)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// checkedIngress is the config of a Caddyfile for a gateway with the hot path alone, which
// brings the directive schild and the rule that a site has it.
func checkedIngress(ingress config.Ingress, dataDir string) (*Ingress, error) {
	n, err := ConfigFor{Site: &config.Site{Ingress: ingress}, DataDir: dataDir, Loaded: onlyHotPath()}.CheckCaddyfile(nil, nil)
	return n.Ingress, err
}

func onlyHotPath() map[string]modules.SchildServiceFactory {
	return map[string]modules.SchildServiceFactory{"schild.hot_path": new(hot_path.HotPathServiceFactory)}
}

func TestPrepareIngress(t *testing.T) {
	dir := embedded_caddy.Dir(t)
	p := embedded_caddy.WriteFile(t, dir, "Caddyfile", "{\n\tadmin localhost:2019\n\tstorage file_system /var/lib/caddy-old\n}\nhttp://a.example.test {\n\timport sites/*.caddy\n\treverse_proxy 127.0.0.1:9\n}\n")
	embedded_caddy.WriteFile(t, dir, "sites/schild.caddy", "schild\n")
	ing, err := checkedIngress(config.Ingress{Caddyfile: p, CaddyStorage: "/data/caddy"}, "/var/lib/schild")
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
	ing, err = checkedIngress(config.Ingress{Caddyfile: p}, "/var/lib/schild")
	if err != nil || ing.StorageRoot != "/var/lib/caddy-old" {
		t.Fatalf("caddyfile storage: %v %v", ing, err)
	}
	p2 := embedded_caddy.WriteFile(t, dir, "Caddyfile2", "http://a.example.test {\n\tschild\n\treverse_proxy 127.0.0.1:9\n}\n")
	ing, err = checkedIngress(config.Ingress{Caddyfile: p2}, "/var/lib/schild")
	if err != nil || ing.StorageRoot != "/var/lib/schild/caddy" {
		t.Fatalf("default storage: %v %v", ing, err)
	}
	// automatic HTTPS and the storage checks stay as the Caddyfile says.
	if strings.Contains(string(ing.JSON), "disable_storage_check") || strings.Contains(string(ing.JSON), `"automatic_https"`) {
		t.Fatalf("ingress config changed automatic HTTPS or storage checks: %s", ing.JSON)
	}
	p3 := embedded_caddy.WriteFile(t, dir, "Caddyfile3", "http://a.example.test {\n\treverse_proxy 127.0.0.1:9\n}\n")
	if _, err := checkedIngress(config.Ingress{Caddyfile: p3}, "/x"); err == nil || !strings.Contains(err.Error(), "without schild") {
		t.Fatalf("unprotected site: %v", err)
	}
	if _, err := checkedIngress(config.Ingress{Caddyfile: filepath.Join(dir, "missing")}, "/x"); err == nil {
		t.Fatal("missing Caddyfile accepted")
	}
	if _, err := checkedIngress(config.Ingress{Caddyfile: embedded_caddy.WriteFile(t, dir, "Caddyfile4", "http://a.example.test {\n\tnot_a_directive\n}\n")}, "/x"); err == nil {
		t.Fatal("unknown directive accepted")
	}
}

// TestValidateIngress: validation provisions the config but has no side
// effects: no storage, no log file and no log directory (the writers are
// provisioned, not opened); a broken log writer is still refused.
func TestValidateIngress(t *testing.T) {
	dir := embedded_caddy.Dir(t)
	p := embedded_caddy.WriteFile(t, dir, "Caddyfile", fmt.Sprintf("{\n\tlog {\n\t\toutput file %s\n\t}\n}\nhttp://a.example.test:%s {\n\tschild\n\tlog {\n\t\toutput file %s\n\t\tformat json\n\t}\n\treverse_proxy 127.0.0.1:9\n}\n",
		filepath.Join(dir, "global", "caddy.log"), embedded_caddy.Port(testport.Free(t)), filepath.Join(dir, "sub", "access.log")))
	ing, err := checkedIngress(config.Ingress{Caddyfile: p}, dir)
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
	dir := embedded_caddy.Dir(t)
	for name, body := range map[string]string{
		"site":     "https://ca.example.test {\n\tacme_server\n}\n",
		"handle":   "https://ca.example.test {\n\tschild\n\thandle /acme/* {\n\t\tacme_server\n\t}\n\treverse_proxy 127.0.0.1:9\n}\n",
		"subroute": "https://ca.example.test {\n\troute {\n\t\tschild\n\t\tacme_server\n\t}\n}\n",
	} {
		p := embedded_caddy.WriteFile(t, dir, "Caddyfile-"+name, body)
		if _, err := checkedIngress(config.Ingress{Caddyfile: p}, dir); err == nil || !strings.Contains(err.Error(), "acme_server") {
			t.Errorf("%s: acme_server accepted: %v", name, err)
		}
	}
	// tls internal (Caddy's local CA for its own sites) stays available.
	p := embedded_caddy.WriteFile(t, dir, "Caddyfile-internal", "https://a.example.test {\n\ttls internal\n\tschild\n\treverse_proxy 127.0.0.1:9\n}\n")
	if _, err := checkedIngress(config.Ingress{Caddyfile: p}, dir); err != nil {
		t.Fatalf("tls internal refused: %v", err)
	}
}

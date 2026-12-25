package caddyplugin_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/deutschland-schild/schild/gateway/internal/core/caddy_config"
)

// adaptCaddyfile adapts a Caddyfile with Caddy's stock adapter (through the
// same entry point Caddy uses: the `schild` directive of caddymodule, ordered
// before redir).
func adaptCaddyfile(t *testing.T, text string) []byte {
	t.Helper()
	dir := t.TempDir()
	p := filepath.Join(dir, "Caddyfile")
	if err := os.WriteFile(p, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	b, warns, err := caddy_config.ReadCaddyfile(p)
	if err != nil {
		t.Fatalf("adapt: %v", err)
	}
	for _, w := range warns {
		t.Logf("warning: %s", w)
	}
	return b
}

// schildHandlers returns the JSON of every http.handlers.schild handler of
// an adapted config, in order.
func schildHandlers(t *testing.T, cfg []byte) []map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(cfg, &m); err != nil {
		t.Fatal(err)
	}
	var out []map[string]any
	var visit func(v any)
	visit = func(v any) {
		switch x := v.(type) {
		case map[string]any:
			if x["handler"] == "schild" {
				out = append(out, x)
			}
			for _, c := range x {
				visit(c)
			}
		case []any:
			for _, c := range x {
				visit(c)
			}
		}
	}
	visit(m["apps"])
	return out
}

// TestDirectiveOrderBeforeRedir: `schild` runs before every handler that can
// answer or rewrite the request (the directive is ordered before `redir`),
// as in the embedded Caddy of `schild run`.
func TestDirectiveOrderBeforeRedir(t *testing.T) {
	cfg := adaptCaddyfile(t, "http://a.example.test {\n\tschild\n\treverse_proxy 127.0.0.1:9\n}\n")
	s := string(cfg)
	i := strings.Index(s, `"handler":"schild"`)
	if i < 0 {
		t.Fatalf("no schild handler: %s", s)
	}
	for _, h := range []string{"reverse_proxy", "file_server", "static_response", "rewrite", "authentication"} {
		if j := strings.Index(s, `"handler":"`+h+`"`); j >= 0 && j < i {
			t.Errorf("%s before schild: %s", h, s)
		}
	}
}

// TestDirectiveSyntaxRefuses: a positional argument that Caddy does not read as a matcher and
// an unknown option are refused.
func TestDirectiveSyntaxRefuses(t *testing.T) {
	for _, bad := range []string{
		"schild on",
		"schild {\n\t\tmode observe\n\t}",
		"schild {\n\t\tconfig /etc/schild/other\n\t}",
	} {
		p := filepath.Join(t.TempDir(), "Caddyfile")
		if err := os.WriteFile(p, []byte("http://a.example.test {\n\t"+bad+"\n\treverse_proxy 127.0.0.1:9\n}\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, _, err := caddy_config.ReadCaddyfile(p); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	// A slash-prefixed positional token is a path matcher of Caddy: schild /api/* inspects
	// that path only.
	if hs := schildHandlers(t, adaptCaddyfile(t, "http://a.example.test {\n\tschild /api/*\n\treverse_proxy 127.0.0.1:9\n}\n")); len(hs) != 1 {
		t.Fatalf("schild handlers: %d", len(hs))
	}
}

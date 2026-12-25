package proxy_command

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/caddyserver/caddy/v2/caddyconfig"

	_ "github.com/deutschland-schild/schild/gateway/caddyplugin/standard" // the modules and the adapter
)

// The proxy speaks HTTP/1 only: no h2c (security review 2.2). It trusts this machine alone and
// has no TLS of its own.
func TestCaddyfileOfTheProxy(t *testing.T) {
	t.Setenv("SCHILD_DATA_DIR", t.TempDir())
	text, err := Caddyfile(Options{Listen: "127.0.0.1:8080", Upstream: "https://app.example"})
	if err != nil {
		t.Fatal(err)
	}
	b, _, err := caddyconfig.GetAdapter("schild").Adapt([]byte(text), map[string]any{"filename": filepath.Join(t.TempDir(), "Caddyfile")})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"handler":"schild"`, `"dial":"app.example:443"`, `"tls":{}`, `"ranges":["127.0.0.1/32","::1/128"]`, `"listen":["127.0.0.1:8080"]`, `"protocols":["h1"]`, `"robots_upstream":"https://app.example"`} {
		if !strings.Contains(string(b), want) {
			t.Errorf("the config lacks %s: %s", want, b)
		}
	}
	if strings.Contains(string(b), "h2c") {
		t.Errorf("h2c in the config: %s", b)
	}
	var levels struct {
		Logging struct {
			Logs map[string]struct{ Level string }
		}
	}
	if err := json.Unmarshal(b, &levels); err != nil {
		t.Fatal(err)
	}
	if logs := levels.Logging.Logs; logs["default"].Level != "WARN" || logs["schild"].Level != "INFO" {
		t.Errorf("levels %+v", logs)
	}
}

func TestProxyRefuses(t *testing.T) {
	for _, args := range [][]string{
		{},
		{"--upstream", "ftp://app.example"},
		{"--upstream", "http://app.example/prefix"},
		{"--upstream", "http://user@app.example"},
		{"--upstream", "http://app.example {"},
		{"--upstream", "http://app.example", "--listen", "8080"},
		{"--upstream", "http://app.example", "--listen", "127.0.0.1:80 {"},
		{"--upstream", "http://app.example", "more"},
	} {
		dir := t.TempDir()
		t.Setenv("SCHILD_DATA_DIR", dir)
		if path, err := Prepare(args, os.Getenv); err == nil {
			t.Errorf("%q: wrote %s", args, path)
		}
		if files, _ := os.ReadDir(dir); len(files) > 0 {
			t.Errorf("%q: left %v", args, files)
		}
	}
}

func TestPrepareWritesTheCaddyfile(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("SCHILD_DATA_DIR", dir)
	path, err := Prepare([]string{"--upstream", "http://127.0.0.1:3000"}, func(name string) string {
		return map[string]string{"SCHILD_LOG_LEVEL": "debug", "SCHILD_LOG_FORMAT": "text", "SCHILD_CADDY_LOG_LEVEL": "loud"}[name]
	})
	if err != nil || path != filepath.Join(dir, "proxy", "Caddyfile") {
		t.Fatalf("%q %v", path, err)
	}
	text, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"level DEBUG", "level WARN", "format console", "http://:8080 {", "bind 127.0.0.1", "reverse_proxy http://127.0.0.1:3000 {"} {
		if !strings.Contains(string(text), want) {
			t.Errorf("the Caddyfile lacks %q:\n%s", want, text)
		}
	}
}

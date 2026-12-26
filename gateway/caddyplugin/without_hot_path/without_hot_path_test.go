// Package without_hot_path tests a build that nobody can use: the plugin without the
// module that checks the requests. It is a package of its own because importing a module
// registers it for the whole test binary.
package without_hot_path

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig"

	_ "github.com/deutschland-schild/schild/gateway/caddyplugin"
	"github.com/deutschland-schild/schild/gateway/internal/core/caddymodule"
)

// AC-3 of RFC-0174: a load is refused with an error that names the missing module, by the
// adapter as well as by Caddy with a config that came another way.
func TestBuildWithoutHotPathIsRefused(t *testing.T) {
	if n := len(caddymodule.Modules()); n != 0 {
		t.Fatalf("%d modules in the build", n)
	}
	dir := t.TempDir()
	t.Setenv("SCHILD_DATA_DIR", dir)
	const site = "http://a.example:8080 {\n\treverse_proxy 127.0.0.1:9\n}\n"
	_, _, err := caddyconfig.GetAdapter("schild").Adapt([]byte(site), map[string]any{"filename": filepath.Join(dir, "Caddyfile")})
	if err == nil || !strings.Contains(err.Error(), "schild.hot_path") {
		t.Errorf("the adapter: %v, want an error that names schild.hot_path", err)
	}

	t.Cleanup(func() { _ = caddy.Stop() })
	app := `{"admin": {"disabled": true}, "apps": {"schild": {}}}`
	if err := caddy.Load([]byte(app), true); err == nil || !strings.Contains(err.Error(), "hot_path.HotPath") {
		t.Errorf("Caddy: %v, want an error that names hot_path.HotPath", err)
	}
}

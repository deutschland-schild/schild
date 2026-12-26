//go:build !release

package standard

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig"

	_ "github.com/deutschland-schild/schild/gateway/caddyplugin"
	"github.com/deutschland-schild/schild/gateway/internal/core/caddymodule"
)

const smallSite = "http://a.example:8080 {\n\tschild\n\treverse_proxy 127.0.0.1:9\n}\n"

const exportToNATS = `{"nats":{"enabled":true,"urls":["nats://127.0.0.1:9"]}}`

// adapted is the Caddy config that `--adapter schild` makes of a small Caddyfile, and
// the app schild in it.
func adapted(t *testing.T) (whole, app map[string]any) {
	t.Helper()
	t.Setenv("SCHILD_DATA_DIR", t.TempDir())
	b, _, err := caddyconfig.GetAdapter("schild").Adapt([]byte(smallSite), map[string]any{"filename": filepath.Join(t.TempDir(), "Caddyfile")})
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, &whole); err != nil {
		t.Fatal(err)
	}
	return whole, whole["apps"].(map[string]any)["schild"].(map[string]any)
}

// The adapter lists every module of the build.
func TestAdapterListsTheModules(t *testing.T) {
	_, app := adapted(t)
	loaded := app["modules"].(map[string]any)
	for id := range caddymodule.Modules() {
		if _, ok := loaded[strings.TrimPrefix(id, "schild.")]; !ok {
			t.Errorf("%s is missing", id)
		}
	}
}

// The settings of a module are checked with the config.
func TestSettingsInTheModule(t *testing.T) {
	for _, c := range []struct{ name, module, want string }{
		{"valid", exportToNATS, ""},
		{"no URL", `{"nats":{"enabled":true}}`, "export.nats.urls"},
		{"out of range", `{"queue_size":1}`, "export.queue_size"},
		{"unknown key", `{"nats":{"servers":[]}}`, "servers"},
	} {
		t.Run(c.name, func(t *testing.T) {
			whole, app := adapted(t)
			app["modules"].(map[string]any)["export"] = json.RawMessage(c.module)
			b, err := json.Marshal(whole)
			if err != nil {
				t.Fatal(err)
			}
			var cfg caddy.Config
			if err := json.Unmarshal(b, &cfg); err != nil {
				t.Fatal(err)
			}
			err = caddy.Validate(&cfg)
			if c.want == "" && err != nil || c.want != "" && (err == nil || !strings.Contains(err.Error(), c.want)) {
				t.Errorf("validate: %v, want %q", err, c.want)
			}
		})
	}
}

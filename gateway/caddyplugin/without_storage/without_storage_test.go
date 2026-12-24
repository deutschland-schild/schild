// Package without_storage tests a build that lacks the storage. It is a package of its own
// because importing a module, as other tests do, registers it for the whole test binary.
package without_storage

import (
	"fmt"
	"maps"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig"

	"github.com/deutschland-schild/schild/gateway/caddyplugin"
	"github.com/deutschland-schild/schild/gateway/internal/apptest/testport"
	_ "github.com/deutschland-schild/schild/gateway/internal/feature/events/caddymodule"
	_ "github.com/deutschland-schild/schild/gateway/internal/feature/hot_path/caddymodule"
)

// This build has the hot path, which every one needs, and the event log, and nobody has the
// storage. The load
// is refused with the name of the module that needs it and of what is missing, and no file
// is made for a database (RFC-0174, AC-3).
func TestABuildWithoutTheStorageIsRefused(t *testing.T) {
	if ids := slices.Sorted(maps.Keys(caddyplugin.Modules())); !slices.Equal(ids, []string{"schild.events", "schild.hot_path"}) {
		t.Fatalf("the build has %v, want the event log and the hot path alone", ids)
	}
	dir := t.TempDir()
	t.Setenv("SCHILD_DATA_DIR", dir)
	site := fmt.Sprintf("config_version: 0\nnode_name: t\nlisten: {proxy: %q, metrics: %q}\nupstream: {url: \"http://127.0.0.1:9\"}\n", testport.Free(t), testport.Free(t))
	cfg, _, err := caddyconfig.GetAdapter("schild").Adapt([]byte(site), map[string]any{"filename": filepath.Join(dir, "schild.yaml")})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = caddy.Stop() })
	err = caddy.Load(cfg, true)
	if err == nil || !strings.Contains(err.Error(), "module schild.events: ") || !strings.Contains(err.Error(), "storage.Storage") {
		t.Fatalf("%v, want an error that names the module and the storage", err)
	}
	if files, _ := filepath.Glob(filepath.Join(dir, "schild.db*")); len(files) != 0 {
		t.Errorf("the core made %v", files)
	}
}

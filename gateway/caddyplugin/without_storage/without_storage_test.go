// Package without_storage tests a build that lacks the storage. It is a package of its own
// because importing a module, as other tests do, registers it for the whole test binary.
package without_storage

import (
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig"

	_ "github.com/deutschland-schild/schild/gateway/caddyplugin"
	_ "github.com/deutschland-schild/schild/gateway/feature/events/caddymodule"
	_ "github.com/deutschland-schild/schild/gateway/feature/hot_path/caddymodule"
	"github.com/deutschland-schild/schild/gateway/internal/apptest/testport"
	"github.com/deutschland-schild/schild/gateway/internal/core/caddymodule"
)

// This build has the hot path, which every one needs, and the event log, and nobody has the
// storage. The load
// is refused with the name of the module that needs it and of what is missing, and no file
// is made for a database (RFC-0174, AC-3).
func TestABuildWithoutTheStorageIsRefused(t *testing.T) {
	if ids := slices.Sorted(maps.Keys(caddymodule.Modules())); !slices.Equal(ids, []string{"schild.events", "schild.limits"}) {
		t.Fatalf("the build has %v, want the event log and the hot path alone", ids)
	}
	// Use a short temp dir so caddy-admin.sock stays within macOS's 104-byte sun_path limit.
	dir, err := os.MkdirTemp("", "ws")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	t.Setenv("SCHILD_DATA_DIR", dir)
	site := fmt.Sprintf("{\n\tauto_https off\n}\nhttp://%s {\n\tschild\n\treverse_proxy 127.0.0.1:9\n}\n", testport.Free(t))
	path := filepath.Join(dir, "Caddyfile")
	if err := os.WriteFile(path, []byte(site), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, _, err := caddyconfig.GetAdapter("schild").Adapt([]byte(site), map[string]any{"filename": path})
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

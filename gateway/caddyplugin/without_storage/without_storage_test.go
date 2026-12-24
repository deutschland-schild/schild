// Package without_storage tests a build that lacks the storage. It is a package of its own
// because importing a module, as other tests do, registers it for the whole test binary.
package without_storage

import (
	"context"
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
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/feature/storage"
)

func init() { caddy.RegisterModule(new(needsStorage)) }

// needsStorage is a module that works with the storage only. It builds itself.
type needsStorage struct{}

func (*needsStorage) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{ID: "schild.test_needs_storage", New: func() caddy.Module { return new(needsStorage) }}
}

func (m *needsStorage) Build(context.Context, modules.SchildCore) (modules.SchildService, error) {
	return m, nil
}

func (*needsStorage) Connect(others modules.Others) error {
	_, err := modules.FindRequired[storage.Storage](others)
	return err
}

func (*needsStorage) StartSlot() modules.StartSlot { return modules.StartSlotFeatures }
func (*needsStorage) StopSlot() modules.StopSlot   { return modules.StopSlotFeatures }
func (*needsStorage) Start()                       {}
func (*needsStorage) Stop()                        {}

// The core brings no module, so nobody has the storage in this build. The load is refused
// with the name of the module that needs it and of what is missing, and no file is made
// for a database (RFC-0174, AC-3).
func TestABuildWithoutTheStorageIsRefused(t *testing.T) {
	if ids := slices.Collect(maps.Keys(caddyplugin.Modules())); !slices.Equal(ids, []string{"schild.test_needs_storage"}) {
		t.Fatalf("the build has %v, the core shall bring no module", ids)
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
	if err == nil || !strings.Contains(err.Error(), "module schild.test_needs_storage: ") || !strings.Contains(err.Error(), "storage.Storage") {
		t.Fatalf("%v, want an error that names the module and the storage", err)
	}
	if files, _ := filepath.Glob(filepath.Join(dir, "schild.db*")); len(files) != 0 {
		t.Errorf("the core made %v", files)
	}
}

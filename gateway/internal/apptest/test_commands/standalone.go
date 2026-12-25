package test_commands

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/deutschland-schild/schild/gateway/internal/apptest/config_text"
)

// WriteStandalone writes caddyfile with the settings of a gateway web-1 whose data lie beside
// it, and returns its path.
func WriteStandalone(t *testing.T, caddyfile string) string {
	t.Helper()
	dir := t.TempDir()
	options, err := config_text.SchildOption(`{"node_name": "web-1", "data_dir": "`+filepath.Join(dir, "data")+`"}`, nil)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "Caddyfile")
	if err := os.WriteFile(path, []byte(config_text.WithGlobalOptions(caddyfile, options)), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

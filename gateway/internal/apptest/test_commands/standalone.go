package test_commands

import (
	"os"
	"path/filepath"
	"testing"
)

// WriteStandalone writes caddyfile and a schild.yaml that names it, and returns the path of
// the schild.yaml.
func WriteStandalone(t *testing.T, caddyfile string) string {
	t.Helper()
	dir := t.TempDir()
	cf := filepath.Join(dir, "Caddyfile")
	if err := os.WriteFile(cf, []byte(caddyfile), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := "config_version: 0\nprofile: production\nnode_name: web-1\ningress:\n  caddyfile: " + cf +
		"\n  storage: " + filepath.Join(dir, "caddy") + "\nstorage:\n  path: " + filepath.Join(dir, "data") + "\n"
	p := filepath.Join(dir, "schild.yaml")
	if err := os.WriteFile(p, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

//go:build !release

package group_of_gateways

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/deutschland-schild/schild/gateway/internal/apptest"
	"github.com/deutschland-schild/schild/gateway/internal/apptest/reload_bench"
)

func (g *GroupNode) StartIngress(t *testing.T) {
	t.Helper()
	g.H = apptest.New(t, apptest.Options{Dir: g.Dir, Caddyfile: reload_bench.GroupCaddyfile, ModuleSettings: g.ModuleSettings()})
	if NodeOf(g.H) == nil || ClusterOf(g.H.Gateway).Files() == nil {
		t.Fatalf("%s: no group for the certificate storage", g.Name)
	}
}

func (g *GroupNode) Storage(path string) string {
	return filepath.Join(g.Dir, "data", "caddy", filepath.FromSlash(path))
}

// put writes a file of the storage as the Caddy module does: the file,
// then the word to the group.
func (g *GroupNode) Put(t *testing.T, key string, b []byte) {
	t.Helper()
	p := g.Storage(key)
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
	ClusterOf(g.H.Gateway).Files().Changed(key)
}

func (g *GroupNode) Has(key string, want []byte) bool {
	b, err := os.ReadFile(g.Storage(key))
	return err == nil && bytes.Equal(b, want)
}

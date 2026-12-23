package impl

import (
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"testing"

	"github.com/deutschland-schild/schild/contract/config"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	group "github.com/deutschland-schild/schild/gateway/internal/feature/cluster"
	"github.com/deutschland-schild/schild/gateway/internal/feature/cluster/impl/mesh"
)

// TestDestructLeavesARunningNode: when Caddy ends it can clean up the module before the
// gateway stops. The gateway closes the node it started, and the module one that never
// started, because nobody else would.
func TestDestructLeavesARunningNode(t *testing.T) {
	t.Parallel()
	secret, err := mesh.NewSecret()
	if err != nil {
		t.Fatal(err)
	}
	secretFile := filepath.Join(t.TempDir(), "secret")
	if err := os.WriteFile(secretFile, []byte(secret), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := &config.Site{}
	cfg.Cluster.Enabled, cfg.Cluster.Name, cfg.Cluster.Listen, cfg.Cluster.SecretFile = true, "web-1", "127.0.0.1:0", secretFile
	for _, running := range []bool{false, true} {
		core := modules.SchildCore{DataDir: t.TempDir(), Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Config: func() *config.Site { return cfg }}
		if _, err := Join(cfg, core.DataDir, core.Log); err != nil {
			t.Fatal(err)
		}
		s := NewClusterState(core)
		if err := s.Open(group.Gateway{}); err != nil {
			t.Fatal(err)
		}
		s.running.Store(running)
		if err := s.Destruct(); err != nil {
			t.Fatal(err)
		}
		if open := s.node.CanWrite() == nil; open != running {
			t.Errorf("a node with running %v: open %v after Destruct", running, open)
		}
		s.Close()
	}
}

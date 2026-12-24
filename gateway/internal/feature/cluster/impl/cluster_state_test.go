package impl

import (
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"testing"

	contractconfig "github.com/deutschland-schild/schild/contract/config"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	group "github.com/deutschland-schild/schild/gateway/internal/feature/cluster"
	"github.com/deutschland-schild/schild/gateway/internal/feature/cluster/config"
	"github.com/deutschland-schild/schild/gateway/internal/feature/cluster/impl/mesh"
)

// TestDestructLeavesARunningNode: when Caddy ends it can clean up the module before the
// gateway stops. The last Stop closes a node that was started, and Destruct one that never
// was, because nobody else would.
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
	settings := config.ClusterConfig{Enabled: true, Name: "web-1", Listen: "127.0.0.1:0", SecretFile: secretFile}
	for _, running := range []bool{false, true} {
		core := modules.SchildCore{DataDir: t.TempDir(), Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
			Config: func() *contractconfig.Site { return &contractconfig.Site{NodeName: "schild"} }}
		s, err := JoinGroup(core, settings)
		if err != nil {
			t.Fatal(err)
		}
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
		s.closeNode()
	}
}

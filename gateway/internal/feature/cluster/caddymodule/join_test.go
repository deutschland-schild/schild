package caddymodule

import (
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"testing"
	"time"

	contractconfig "github.com/deutschland-schild/schild/contract/config"
	"github.com/deutschland-schild/schild/gateway/internal/apptest/test_config"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/feature/cluster"
)

// gatewayWith is a gateway with a data directory of its own.
func gatewayWith(t *testing.T) modules.SchildCore {
	t.Helper()
	return modules.SchildCore{Gateway: new(modules.GatewayIdentity), DataDir: t.TempDir(), Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Started: time.Now(),
		Config: func() *contractconfig.Site { return &contractconfig.Site{NodeName: "schild"} }}
}

// settingsWithSecret are the settings of a node, with a secret file of its own.
func settingsWithSecret(t *testing.T, listen string) string {
	t.Helper()
	file := filepath.Join(t.TempDir(), "secret")
	if err := os.WriteFile(file, []byte("TEST ONLY a secret of the test group, long enough"), 0o600); err != nil {
		t.Fatal(err)
	}
	return fmt.Sprintf(`{"enabled": true, "name": "web-1", "listen": %q, "advertise": "127.0.0.1:8790", "secret_file": %q}`, listen, file)
}

func build(t *testing.T, core modules.SchildCore, raw string) (cluster.HasGroup, error) {
	t.Helper()
	m, err := load(t, raw)
	if err != nil {
		t.Fatal(err)
	}
	service, err := m.Build(t.Context(), core)
	if err != nil {
		return nil, err
	}
	return service.(cluster.HasGroup), nil
}

// TestBuildJoinsOnce: the first config takes the gateway into its group. The config of a
// reload finds who it is in the state, and does not join again: the secret may be gone by then.
func TestBuildJoinsOnce(t *testing.T) {
	core, settings := gatewayWith(t), settingsWithSecret(t, "127.0.0.1:8790")
	first, end := test_config.New(t, core)
	joined, err := build(t, first, settings)
	if err != nil {
		t.Fatal(err)
	}
	who := joined.Identity()
	if !who.InGroup() || who.Name != "web-1" || who.HashKey == nil {
		t.Fatalf("after the join: %+v", who)
	}
	if err := os.RemoveAll(filepath.Join(core.DataDir, "cluster")); err != nil {
		t.Fatal(err)
	}
	next, endNext := test_config.New(t, core)
	reloaded, err := build(t, next, settings)
	if err != nil {
		t.Fatal(err)
	}
	if reloaded.Identity() != who {
		t.Errorf("after a reload %+v, before %+v", reloaded.Identity(), who)
	}
	if _, err := os.Stat(filepath.Join(core.DataDir, "cluster")); !os.IsNotExist(err) {
		t.Errorf("the reload joined again: %v", err)
	}
	end()
	endNext()
	if n := clusterStates.References(core.Gateway); n != 0 {
		t.Errorf("%d configs still hold the state", n)
	}
}

// A gateway that cannot join refuses the config, and the next one tries again. Without
// cluster.enabled there is no cluster directory at all.
func TestBuildWithoutAGroup(t *testing.T) {
	core := gatewayWith(t)
	config, end := test_config.New(t, core)
	defer end()
	if _, err := build(t, config, `{"enabled": true, "name": "web-1", "listen": "127.0.0.1:8790", "secret_file": "/no/such/file"}`); err == nil {
		t.Error("a gateway without the secret of its group was not refused")
	}
	alone, err := build(t, config, `{}`)
	if err != nil {
		t.Fatal(err)
	}
	if who := alone.Identity(); who != (cluster.Identity{}) || alone.Group() != nil {
		t.Errorf("a gateway alone is %+v", who)
	}
	if _, err := os.Stat(filepath.Join(core.DataDir, "cluster")); !os.IsNotExist(err) {
		t.Errorf("a gateway alone has a cluster directory: %v", err)
	}
}

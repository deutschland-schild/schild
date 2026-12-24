package caddymodule

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	contractconfig "github.com/deutschland-schild/schild/contract/config"
	"github.com/deutschland-schild/schild/gateway/internal/apptest/test_config"
	"github.com/deutschland-schild/schild/gateway/internal/apptest/testport"
	"github.com/deutschland-schild/schild/gateway/internal/core/host_commands"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/feature/cluster"
	"github.com/deutschland-schild/schild/gateway/internal/feature/cluster/impl"
	"github.com/deutschland-schild/schild/gateway/internal/feature/storage/store"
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

func build(t *testing.T, core modules.SchildCore, raw string) (*impl.ClusterService, error) {
	t.Helper()
	m, err := load(t, raw)
	if err != nil {
		t.Fatal(err)
	}
	service, err := m.Build(t.Context(), core)
	if err != nil {
		return nil, err
	}
	return service.(*impl.ClusterService), nil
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
	alone.LeaveTraffic()
	if stage := alone.GroupStage(); !stage.InService() || stage.Leaving() {
		t.Error("a gateway alone left traffic")
	}
	if answer := alone.HostCommands()[0].Handler(t.Context(), host_commands.Request{}); answer.OK || !strings.Contains(answer.Error, "no node of a group") {
		t.Errorf("schild cluster drain on a gateway alone: %+v", answer)
	}
	if _, err := os.Stat(filepath.Join(core.DataDir, "cluster")); !os.IsNotExist(err) {
		t.Errorf("a gateway alone has a cluster directory: %v", err)
	}
}

// forCluster is a core that shares nothing.
func forCluster() modules.ForCluster {
	return modules.ForCluster{
		SharedValues: func() []modules.ValueForGroup { return nil },
		SharedTables: func() []modules.TableForGroup { return nil },
		RetryRules:   func(context.Context) {},
		Ready:        func() bool { return true },
		InstalledAt:  func(context.Context) string { return "" },
		LoadedConfig: func() ([]byte, string) { return nil, "" },
		NameGateway:  func(string) {},
	}
}

// TestLeaveTraffic: the node is out of service at once, and goes on for cluster.drain.delay_s,
// so that the balancer sees it before a connection is refused.
func TestLeaveTraffic(t *testing.T) {
	core := gatewayWith(t)
	db, err := store.Open(filepath.Join(core.DataDir, "schild.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	core.ForCluster = forCluster()
	config, end := test_config.New(t, core)
	defer end()
	settings := strings.TrimSuffix(settingsWithSecret(t, testport.Free(t)), "}") + `, "drain": {"delay_s": 1}}`
	service, err := build(t, config, settings)
	if err != nil {
		t.Fatal(err)
	}
	if err := test_config.Load(t, service, test_config.Storage(db)); err != nil {
		t.Fatal(err)
	}
	service.Start()
	defer service.Stop()
	stage := service.GroupStage()
	if stage.Leaving() {
		t.Error("the node leaves before it was asked to")
	}
	begun := time.Now()
	service.LeaveTraffic()
	if waited := time.Since(begun); waited < time.Second {
		t.Errorf("the stop goes on after %s, before cluster.drain.delay_s", waited)
	}
	if stage.InService() || !stage.Leaving() {
		t.Errorf("in service %v, leaving %v", stage.InService(), stage.Leaving())
	}
}

// TestLoadHoldsThePort: the first config opens the node, and one of a reload finds it open.
// A config that is refused before its Start gives the port back.
func TestLoadHoldsThePort(t *testing.T) {
	core, address := gatewayWith(t), testport.Free(t)
	settings := settingsWithSecret(t, address)
	db, err := store.Open(filepath.Join(core.DataDir, "schild.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	core.ForCluster = forCluster()
	load := func() (end func(), err error) {
		config, end := test_config.New(t, core)
		service, err := build(t, config, settings)
		if err != nil {
			t.Fatal(err)
		}
		return end, test_config.Load(t, service, test_config.Storage(db))
	}

	taken, err := net.Listen("tcp", address)
	if err != nil {
		t.Fatal(err)
	}
	end, err := load()
	if err == nil {
		t.Error("a port that is taken did not refuse the config")
	}
	end()
	_ = taken.Close()

	end, err = load()
	if err != nil {
		t.Fatal(err)
	}
	if l, err := net.Listen("tcp", address); err == nil {
		_ = l.Close()
		t.Error("the port is free after Load")
	}
	endNext, err := load()
	if err != nil {
		t.Errorf("the config of a reload: %v", err)
	}
	endNext()
	end()
	l, err := net.Listen("tcp", address)
	if err != nil {
		t.Fatalf("a refused config keeps the port: %v", err)
	}
	_ = l.Close()
}

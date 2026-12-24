//go:build !release

package impl_test

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/deutschland-schild/schild/gateway/internal/apptest"
	"github.com/deutschland-schild/schild/gateway/internal/apptest/test_commands"
	"github.com/deutschland-schild/schild/gateway/internal/apptest/testport"
	"github.com/deutschland-schild/schild/gateway/internal/core/host_commands"
	"github.com/deutschland-schild/schild/gateway/internal/feature/cluster"
	"github.com/deutschland-schild/schild/gateway/internal/feature/cluster/config"
	"github.com/deutschland-schild/schild/gateway/internal/feature/cluster/impl"
	"github.com/deutschland-schild/schild/gateway/internal/feature/cluster/impl/mesh"
	"github.com/deutschland-schild/schild/gateway/internal/feature/storage/store"
)

func clusterConfig(t *testing.T, name, listen, secretFile string) (cfgPath, dataDir string) {
	t.Helper()
	dir := t.TempDir()
	dataDir = filepath.Join(dir, "data")
	cfgPath = filepath.Join(dir, "caddy.json")
	settings := "{}"
	if listen != "" {
		settings = fmt.Sprintf(`{"enabled": true, "listen": %q, "secret_file": %q}`, listen, secretFile)
	}
	caddyJSON := fmt.Sprintf(`{"apps": {"schild": {"site": {"config_version": 0, "node_name": %q, "upstream": {"url": "http://127.0.0.1:8081"}, "storage": {"path": %q}}, "modules": {"cluster": %s}}}}`, name, dataDir, settings)
	if err := os.WriteFile(cfgPath, []byte(caddyJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	return cfgPath, dataDir
}

func clusterCmd(t *testing.T, cfg string, args ...string) (string, error) {
	t.Helper()
	var out bytes.Buffer
	err := impl.RunCluster(append(args, "-config", cfg), &out, time.Now)
	return out.String(), err
}

// runNode sets a node up from its secret, as schild does at its start, and
// runs it.
func runNode(t *testing.T, dataDir, name, listen string, secret []byte, peers []string) *mesh.Node {
	t.Helper()
	dir := mesh.Dir(dataDir)
	if _, _, err := mesh.Configure(dir, name, listen, secret, nil); err != nil {
		t.Fatal(err)
	}
	node, err := mesh.Open(mesh.Options{Dir: dir, Listen: listen, Hold: 200 * time.Millisecond, Peers: peers})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); _ = node.Run(ctx) }()
	t.Cleanup(func() { cancel(); <-done; node.Close() })
	for node.Addr() == "" {
		time.Sleep(5 * time.Millisecond)
	}
	return node
}

func TestClusterCommands(t *testing.T) {
	var sec bytes.Buffer
	if err := impl.RunCluster([]string{"secret"}, &sec, time.Now); err != nil {
		t.Fatal(err)
	}
	secret := bytes.TrimSpace(sec.Bytes())
	secretFile := filepath.Join(t.TempDir(), "cluster.secret")
	if err := os.WriteFile(secretFile, secret, 0o600); err != nil {
		t.Fatal(err)
	}
	addr1, addr2 := testport.Free(t), testport.Free(t)
	cfg1, data1 := clusterConfig(t, "web-1", addr1, secretFile)
	cfg2, data2 := clusterConfig(t, "web-2", addr2, secretFile)

	if _, err := clusterCmd(t, cfg1, "status"); err == nil || !strings.Contains(err.Error(), "no group") {
		t.Fatalf("status before the first start: %v", err)
	}
	// Joining by code is gone: a group is set up by its secret file.
	for _, sub := range []string{"init", "invite", "join"} {
		if _, err := clusterCmd(t, cfg1, sub); err == nil || !strings.Contains(err.Error(), "unknown command") {
			t.Errorf("cluster %s: %v", sub, err)
		}
	}

	runNode(t, data1, "web-1", addr1, secret, nil)
	// The node key is readable by its owner only.
	if fi, err := os.Stat(filepath.Join(mesh.Dir(data1), "node.key")); err != nil || fi.Mode().Perm() != 0o600 {
		t.Errorf("node key: %v, mode %v", err, fi.Mode().Perm())
	}
	two := runNode(t, data2, "web-2", addr2, secret, []string{addr1})
	deadline := time.Now().Add(10 * time.Second)
	for len(two.Reachable()) != 1 {
		if time.Now().After(deadline) {
			t.Fatal("web-2 did not find web-1")
		}
		time.Sleep(20 * time.Millisecond)
	}

	out, err := clusterCmd(t, cfg2, "status")
	if err != nil || !strings.Contains(out, "web-1") || !strings.Contains(out, "web-2") || !strings.Contains(out, "this node") {
		t.Fatalf("status on web-2: %q, %v", out, err)
	}
	out, err = clusterCmd(t, cfg1, "remove", "web-2")
	if err != nil || !strings.Contains(out, "no member any more") {
		t.Fatalf("remove: %q, %v", out, err)
	}
	out, _ = clusterCmd(t, cfg1, "status")
	if !regexp.MustCompile(`web-2\s+gateway\s+\S+\s+removed`).MatchString(out) {
		t.Errorf("status after the removal: %q", out)
	}
	if _, err := clusterCmd(t, cfg1, "remove", "web-2"); err == nil {
		t.Error("a removed node was removed again")
	}
}

func TestClusterSecret(t *testing.T) {
	var out bytes.Buffer
	if err := impl.RunCluster([]string{"secret"}, &out, time.Now); err != nil || !regexp.MustCompile(`^[0-9a-f]{64}\n$`).MatchString(out.String()) {
		t.Fatalf("secret: %q, %v", out.String(), err)
	}
	var again bytes.Buffer
	_ = impl.RunCluster([]string{"secret"}, &again, time.Now)
	if again.String() == out.String() {
		t.Error("two secrets are the same")
	}
}

// drain names the node as the group does: cluster.name, or with
// cluster.name_from_host its host, before node_name.
func TestDrainNamesTheMember(t *testing.T) {
	settings := &config.ClusterConfig{Name: "web-3"}
	if got := impl.DrainMessage(settings, "schild", "ignored"); !strings.HasPrefix(got, "web-3 left traffic") {
		t.Errorf("with cluster.name: %q", got)
	}
	settings.Name, settings.NameFromHost = "", true
	if got := impl.DrainMessage(settings, "schild", "web-4.example.net"); !strings.HasPrefix(got, "web-4 left traffic") {
		t.Errorf("with cluster.name_from_host: %q", got)
	}
}

// FEAT-16: `schild cluster remove` changes the roster, which is no part of
// schild.db: its entry is written before the command reports.
func TestAuditClusterRemove(t *testing.T) {
	t.Setenv("SUDO_USER", "deploy")
	var sec bytes.Buffer
	if err := impl.RunCluster([]string{"secret"}, &sec, time.Now); err != nil {
		t.Fatal(err)
	}
	secret := bytes.TrimSpace(sec.Bytes())
	secretFile := filepath.Join(t.TempDir(), "cluster.secret")
	if err := os.WriteFile(secretFile, secret, 0o600); err != nil {
		t.Fatal(err)
	}
	addr1, addr2 := testport.Free(t), testport.Free(t)
	cfg1, data1 := clusterConfig(t, "web-1", addr1, secretFile)
	_, data2 := clusterConfig(t, "web-2", addr2, secretFile)
	runNode(t, data1, "web-1", addr1, secret, nil)
	two := runNode(t, data2, "web-2", addr2, secret, []string{addr1})
	for deadline := time.Now().Add(10 * time.Second); len(two.Reachable()) != 1; time.Sleep(20 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("web-2 did not find web-1")
		}
	}
	// The first command on a node without a store creates it, as `schild
	// allow` does.
	if _, err := clusterCmd(t, cfg1, "status"); err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(filepath.Join(data1, "schild.db"))
	if err != nil {
		t.Fatal(err)
	}
	st.Close()
	test_commands.NoAuditEntry(t, data1, "remove of an unknown node", func() {
		if _, err := clusterCmd(t, cfg1, "remove", "web-9"); err == nil {
			t.Fatal("an unknown node removed")
		}
	})
	e := test_commands.NewAuditEntry(t, data1, "cluster.remove", "cli:cluster remove", func() {
		if out, err := clusterCmd(t, cfg1, "remove", "web-2"); err != nil {
			t.Fatalf("%v: %s", err, out)
		}
	})
	if e.Class != "change" || e.Subject.Kind != "node" || e.Subject.ID != two.ID() || e.Field("/name") != `removed "web-2" -> null` {
		t.Fatalf("cluster remove: %s (node %s)", e.Raw, two.ID())
	}
	test_commands.NoAuditEntry(t, data1, "second remove", func() {
		if _, err := clusterCmd(t, cfg1, "remove", "web-2"); err == nil {
			t.Fatal("a removed node removed again")
		}
	})
}

// FEAT-16: `schild cluster drain` goes through the control path; the node
// writes the entry before it leaves traffic. A gateway that is no node of a
// group refuses and writes none.
func TestAuditClusterDrain(t *testing.T) {
	alone := apptest.New(t, apptest.Options{Dir: apptest.ShortDir(t)})
	aloneData, _ := test_commands.ServeControl(t, alone)
	ctx := context.Background()
	test_commands.NoAuditEntry(t, aloneData, "drain of a gateway without a group", func() {
		resp, err := host_commands.Call(ctx, aloneData, host_commands.Request{Op: host_commands.OpDrain, HostUser: "deploy"})
		if err != nil || resp.OK {
			t.Fatalf("drain without a group: %+v, %v", resp, err)
		}
	})

	secretFile := filepath.Join(t.TempDir(), "cluster.secret")
	if err := os.WriteFile(secretFile, []byte(strings.Repeat("ab", 32)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	h := apptest.New(t, apptest.Options{Dir: apptest.ShortDir(t), ModuleSettings: map[string]string{"cluster": fmt.Sprintf(`{"enabled": true, "listen": %q, "secret_file": %q}`, apptest.FreeAddr(t), secretFile)}})
	if nodeOf(h) == nil {
		t.Fatal("the harness is no node of a group")
	}
	data, _ := test_commands.ServeControl(t, h)
	e := test_commands.NewAuditEntry(t, data, "cluster.drain", "cli:cluster drain", func() {
		resp, err := host_commands.Call(ctx, data, host_commands.Request{Op: host_commands.OpDrain, HostUser: "deploy"})
		if err != nil || !resp.OK {
			t.Fatalf("drain: %+v, %v", resp, err)
		}
	})
	if e.Class != "change" || e.Subject.Kind != "node" || e.Subject.ID != nodeOf(h).ID() || len(e.Change.Fields) != 0 {
		t.Fatalf("cluster drain: %s", e.Raw)
	}
}

// nodeOf is the node of a gateway in its group, nil without one.
func nodeOf(h *apptest.Harness) *mesh.Node {
	g := apptest.Module[cluster.HasGroup](h).Group()
	if g == nil {
		return nil
	}
	return g.Records().(*mesh.Node)
}

//go:build !release

package caddyplugin

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2"

	contract "github.com/deutschland-schild/schild/contract/cluster"
	"github.com/deutschland-schild/schild/gateway/feature/cluster"
	"github.com/deutschland-schild/schild/gateway/feature/cluster/clustertest"
	"github.com/deutschland-schild/schild/gateway/feature/storage/store"
	"github.com/deutschland-schild/schild/gateway/internal/apptest/testport"
	"github.com/deutschland-schild/schild/gateway/internal/core"
)

// groupOfTwo is a gateway with its Caddyfile, and another node of its group: only the
// node, which sees the gateway as every other gateway would.
type groupOfTwo struct {
	*ingressSite
	other *clustertest.MeshNode
	state *clustertest.ClusterState
	id    string // of the gateway
}

func startGroupOfTwo(t *testing.T) *groupOfTwo {
	t.Helper()
	g := &groupOfTwo{ingressSite: writeIngress(t, "a.example.test")}
	secret, err := clustertest.NewGroupSecret()
	if err != nil {
		t.Fatal(err)
	}
	secretFile := filepath.Join(g.dir, "secret")
	g.write(secretFile, secret+"\n")
	key, err := clustertest.ReadGroupSecret(secretFile)
	if err != nil {
		t.Fatal(err)
	}
	mine, others := testport.Free(t), testport.Free(t)
	g.modules = map[string]string{"cluster": fmt.Sprintf(`{"enabled": true, "listen": %q, "secret_file": %q, "peers": [%q]}`, mine, secretFile, others)}
	dir := clustertest.MeshDir(t.TempDir())
	if _, _, err := clustertest.ConfigureMeshNode(dir, "web-2", others, key, nil); err != nil {
		t.Fatal(err)
	}
	if g.other, err = clustertest.OpenMeshNode(clustertest.MeshNodeOptions{Dir: dir, Listen: others, Peers: []string{mine}, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	ended := make(chan error, 1)
	go func() { ended <- g.other.Run(ctx) }()
	t.Cleanup(func() {
		cancel()
		<-ended
		g.other.Close()
	})
	g.start(g.dir)
	g.state = stateOf(g.app)
	g.id = g.state.Node().ID()
	g.waitFor("the gateway is in service, and web-2 reaches it", func() bool {
		return g.ready() == http.StatusOK && g.state.WarmDone() && slices.Contains(g.other.Reachable(), g.id)
	})
	return g
}

// stateOf is the group of a gateway, nil when it runs alone.
func stateOf(app *core.Gateway) *clustertest.ClusterState {
	for _, m := range app.RunningModules() {
		if m, ok := m.(cluster.Cluster); ok {
			state, _ := m.Group().(*clustertest.ClusterState)
			return state
		}
	}
	return nil
}

func (g *groupOfTwo) waitFor(what string, ok func() bool) {
	g.t.Helper()
	for deadline := time.Now().Add(30 * time.Second); !ok(); time.Sleep(20 * time.Millisecond) {
		if time.Now().After(deadline) {
			g.t.Fatalf("not within 30 s: %s", what)
		}
	}
}

func (g *groupOfTwo) ready() int {
	code, err := visit(http.DefaultClient, g.addr, "/.schild/readyz", "20.0.0.1")
	if err != nil {
		return 0
	}
	return code
}

// share sets a value on the gateway and waits until web-2 has it.
func (g *groupOfTwo) share(key string) {
	g.t.Helper()
	if err := databaseOf(g.app).Put(g.t.Context(), key, []byte("set on web-1")); err != nil {
		g.t.Fatal(err)
	}
	g.waitFor("web-2 has "+key, func() bool {
		rec, err := g.other.Get(contract.ClassSettings, contract.EntryID(key, ""))
		return err == nil && rec != nil
	})
}

// undisturbed runs f and says what the group notices of it. The balancer and web-2 look
// all the time.
func (g *groupOfTwo) undisturbed(f func()) {
	t := g.t
	t.Helper()
	addr, rounds := g.state.Node().Addr(), g.state.SharedRounds()
	marks := g.state.StateHashes()
	var looks, out, gone atomic.Int64
	ctx, stop := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		for ctx.Err() == nil {
			// The listener of the website is Caddy's: a connection it closes is no answer.
			if code := g.ready(); code != 0 && code != http.StatusOK {
				out.Add(1)
			}
			if !slices.Contains(g.other.Reachable(), g.id) {
				gone.Add(1)
			}
			looks.Add(1)
			time.Sleep(5 * time.Millisecond)
		}
	}()
	f()
	http.DefaultClient.CloseIdleConnections()
	seen := looks.Load()
	g.waitFor("the balancer looks again", func() bool { return looks.Load() > seen+20 })
	stop()
	<-done

	if out.Load() != 0 || gone.Load() != 0 {
		t.Errorf("in %d looks the gateway was out of traffic %d times, and out of reach of web-2 %d times", looks.Load(), out.Load(), gone.Load())
	}
	if now := stateOf(g.app); now != g.state {
		t.Error("the gateway has another state of its group")
	}
	if now := g.state.Node().Addr(); now != addr {
		t.Errorf("the mesh listens on %s, before on %s", now, addr)
	}
	if g.state.SharedRounds() < rounds || !g.state.Node().Synced() {
		t.Error("the sync began anew")
	}
	if now := g.state.StateHashes(); fmt.Sprint(now) != fmt.Sprint(marks) {
		t.Errorf("the shared state is %v, before %v", now, marks)
	}
}

// TestReloadKeepsTheGroup: a reload does not take a gateway out of traffic, and the
// others do not notice it. What is set afterwards still reaches them.
func TestReloadKeepsTheGroup(t *testing.T) {
	g := startGroupOfTwo(t)
	g.share("test_before_v1")
	for _, change := range []func(){
		func() { withoutWaitingPage(t, g.dir) },
		func() { g.write(g.caddyfile, g.text("a.example.test", "b.example.test")) },
		func() {}, // the same config
	} {
		change()
		g.undisturbed(func() {
			if err := g.reload(); err != nil {
				t.Fatal(err)
			}
		})
	}
	if gateIn(g.app).WaitingPage() {
		t.Error("the reload did not take the settings")
	}
	g.serves("a.example.test", "b.example.test")
	g.share("test_after_v1")
}

// TestTheNodeEndsWithTheGateway: the node outlives the config it started with, and ends
// once, with the last one. It gives its port back and closes its store.
func TestTheNodeEndsWithTheGateway(t *testing.T) {
	g := startGroupOfTwo(t)
	if err := g.reload(); err != nil {
		t.Fatal(err)
	}
	node := g.state.Node()
	if err := node.CanWrite(); err != nil {
		t.Fatalf("the node after a reload: %v", err)
	}
	if err := caddy.Stop(); err != nil {
		t.Fatal(err)
	}
	if node.CanWrite() == nil {
		t.Error("the store of the node is open after the gateway ended")
	}
	port, err := net.Listen("tcp", node.Addr())
	if err != nil {
		t.Fatalf("the port of the mesh is taken after the gateway ended: %v", err)
	}
	_ = port.Close()
}

// TestRefusedReloadKeepsTheGroup: neither a reload that Caddy gives up after the modules
// were built, nor one that changes the group, touches the node that runs.
func TestRefusedReloadKeepsTheGroup(t *testing.T) {
	g := startGroupOfTwo(t)
	cfg, err := g.adapt()
	if err != nil {
		t.Fatal(err)
	}
	g.undisturbed(func() { refusedWith(t, cfg, func() {}) })

	before := g.modules["cluster"]
	for _, change := range [][2]string{{`"peers": [`, `"allow_public_listen": true, "peers": [`}, {`"enabled": true`, `"enabled": false`}} {
		g.modules["cluster"] = strings.Replace(before, change[0], change[1], 1)
		g.undisturbed(func() {
			if err := g.reload(); err == nil || !strings.Contains(err.Error(), "cluster") {
				t.Errorf("%s: %v, want a refusal that names cluster", change[1], err)
			}
		})
	}
	g.modules["cluster"] = before
	g.share("test_after_v1")
}

// TestReloadOfAGroupDoesNotWait: the shutdown_delay is for the end of the process. Caddy alone
// waits for it at a reload too, when the new Caddyfile has no website on a port any more.
func TestReloadOfAGroupDoesNotWait(t *testing.T) {
	g := startGroupOfTwo(t)
	_, port, err := net.SplitHostPort(testport.Free(t))
	if err != nil {
		t.Fatal(err)
	}
	old := g.addr
	text := strings.Replace(g.text("a.example.test"), "auto_https off\n", "auto_https off\n\tshutdown_delay 10s\n", 1)
	g.write(g.caddyfile, text)
	if err := g.reload(); err != nil {
		t.Fatal(err)
	}
	g.write(g.caddyfile, strings.ReplaceAll(text, ":"+g.port+" ", ":"+port+" "))
	begun := time.Now()
	if err := g.reload(); err != nil {
		t.Fatal(err)
	}
	if took := time.Since(begun); took > 8*time.Second {
		t.Errorf("the reload took %s", took)
	}
	if connection, err := net.DialTimeout("tcp", old, time.Second); err == nil {
		_ = connection.Close()
		t.Error("the old port is still open, so the reload closed no listener")
	}
}

// TestLastConfigEndsTheGroup: when Caddy ends, the port of the mesh is free, cluster.db
// is closed, and web-2 does not reach the gateway any more.
func TestLastConfigEndsTheGroup(t *testing.T) {
	g := startGroupOfTwo(t)
	if err := g.reload(); err != nil { // two configs had the state
		t.Fatal(err)
	}
	http.DefaultClient.CloseIdleConnections()
	addr := g.state.Node().Addr()
	if err := caddy.Stop(); err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		t.Fatalf("the port of the mesh: %v", err)
	}
	_ = ln.Close()
	if err := g.state.Node().CanWrite(); err == nil {
		t.Error("cluster.db is still open")
	}
	g.waitFor("web-2 misses the gateway", func() bool { return !slices.Contains(g.other.Reachable(), g.id) })
}

// TestFirstConfigThatFailsFreesTheGroup: a config that fails after the port of the mesh
// was bound leaves nothing behind, and the next one starts.
func TestFirstConfigThatFailsFreesTheGroup(t *testing.T) {
	s := writeIngress(t, "a.example.test")
	secret, err := clustertest.NewGroupSecret()
	if err != nil {
		t.Fatal(err)
	}
	secretFile := filepath.Join(s.dir, "secret")
	s.write(secretFile, secret+"\n")
	s.modules = map[string]string{"cluster": fmt.Sprintf(`{"enabled": true, "listen": %q, "secret_file": %q}`, testport.Free(t), secretFile)}
	cfg, err := s.adapt()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = caddy.Stop() })
	refusedWith(t, cfg, func() {})
	s.start(s.dir)
	if _, err := databaseOf(s.app).Get(t.Context(), "nothing_v1"); !errors.Is(err, store.ErrNotFound) {
		t.Fatal(err)
	}
}

// TestAdapterMakesTheConfigOfAGroup: the adapter makes the whole config for a gateway of a
// group. Settings of a group that somebody puts into the JSON behind the adapter are refused:
// Caddy would keep the certificates on this gateway alone.
func TestAdapterMakesTheConfigOfAGroup(t *testing.T) {
	s := writeIngress(t, "a.example.test")
	alone, err := s.adapt()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(alone), `"grace_period":"30s"`) {
		t.Errorf("a gateway outside a group has no grace period of 30s: %s", alone)
	}
	secret, err := clustertest.NewGroupSecret()
	if err != nil {
		t.Fatal(err)
	}
	secretFile := filepath.Join(s.dir, "secret")
	s.write(secretFile, secret+"\n")
	settings := fmt.Sprintf(`{"enabled":true,"listen":%q,"secret_file":%q}`, testport.Free(t), secretFile)
	edited := editSettings(t, alone, map[string]string{"cluster": settings})

	t.Cleanup(func() { _ = caddy.Stop() })
	if err := caddy.Load(edited, true); err == nil || !strings.Contains(err.Error(), "schild reload") {
		t.Fatalf("without the adapter: %v, want a refusal that names schild reload", err)
	}
	_ = caddy.Stop()

	s.modules = map[string]string{"cluster": settings}
	cfg, err := s.adapt()
	if err != nil {
		t.Fatal(err)
	}
	var made struct {
		Storage struct {
			Module string `json:"module"`
		} `json:"storage"`
		Apps struct {
			HTTP struct {
				GracePeriod string `json:"grace_period"`
			} `json:"http"`
			Schild struct {
				Modules map[string]json.RawMessage `json:"modules"`
			} `json:"schild"`
		} `json:"apps"`
	}
	if err := json.Unmarshal(cfg, &made); err != nil {
		t.Fatal(err)
	}
	if made.Storage.Module != "schild_cluster" || made.Apps.HTTP.GracePeriod != "30s" {
		t.Errorf("storage %q, grace period %q", made.Storage.Module, made.Apps.HTTP.GracePeriod)
	}
	var kept, put any
	if err := errors.Join(json.Unmarshal(made.Apps.Schild.Modules["cluster"], &kept), json.Unmarshal([]byte(settings), &put)); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(kept, put) {
		t.Errorf("settings of the group %s", made.Apps.Schild.Modules["cluster"])
	}
	if err := caddy.Load(cfg, true); err != nil {
		t.Fatal(err)
	}
}

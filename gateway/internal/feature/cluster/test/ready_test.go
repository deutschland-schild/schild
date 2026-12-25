//go:build !release

package test

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/deutschland-schild/schild/contract/decisions"
	"github.com/deutschland-schild/schild/gateway/internal/apptest"
	"github.com/deutschland-schild/schild/gateway/internal/apptest/group_of_gateways"
	"github.com/deutschland-schild/schild/gateway/internal/apptest/reload_bench"
	clusterimpl "github.com/deutschland-schild/schild/gateway/internal/feature/cluster/impl"
	"github.com/deutschland-schild/schild/gateway/internal/feature/cluster/impl/mesh"
)

// An address with a running block is erased while a node is down. When the
// node is back and in step with the group, it must not refuse the address
// any more (finding of the measurement, 08t).
func TestReturningNodeDropsTheBlockOfAnErasedAddressBeforeItIsInStep(t *testing.T) {
	apptest.Parallel(t)
	a, b := group_of_gateways.Pair(t)
	const ip = "203.0.113.200"
	a.Block(ip, decisions.IncidentOfRecord("S-ERASED-AWAY"), 7*24*time.Hour)
	b.H.WaitFor("web-2 blocks the address", func() bool { return b.Blocked(ip) == decisions.IncidentOfRecord("S-ERASED-AWAY") })
	apptest.BehaviourOf(b.H.Gateway).FlushBlocks()
	if err := b.H.Stop(); err != nil {
		t.Fatal(err)
	}
	a.H.Login()
	if code, body := a.H.API("POST", "/privacy/delete", map[string]any{"ip": ip, "confirm": true}); code != 200 {
		t.Fatalf("erasure: %d %s", code, body)
	}
	time.Sleep(time.Second) // web-1 told the group
	b.Start(t)
	b.H.WaitFor("web-2 is in step", func() bool { return group_of_gateways.NodeOf(b.H).Synced() })
	if got := b.Blocked(ip); !got.IsZero() {
		t.Errorf("in step with the group, web-2 still blocks the erased address (%s)", got)
		b.H.WaitFor("web-2 drops it later", func() bool { return b.Blocked(ip).IsZero() })
	}
	if resp := b.H.Visit("GET", "/", ip, "", ""); resp.StatusCode != 200 {
		t.Errorf("a request of the erased address on web-2: %d", resp.StatusCode)
	}
}

// A node that never was in step with its group holds nothing of it: it
// stays out of traffic however long it reaches no member (finding H1 of the
// hardening measurement: it answered ready after ten seconds and let an
// address pass that the group blocks).
func TestFreshNodeThatReachesNoMemberStaysOutOfTraffic(t *testing.T) {
	t.Cleanup(clusterimpl.SetFirstSyncWait(300 * time.Millisecond))
	secretFile := filepath.Join(t.TempDir(), "cluster.secret")
	secret, err := mesh.NewSecret()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(secretFile, []byte(secret+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// The named peer is an address nothing listens on.
	h := apptest.New(t, apptest.Options{ModuleSettings: group_of_gateways.InGroup(fmt.Sprintf(`{"enabled": true, "listen": %q, "secret_file": %q, "peers": [%q]}`, apptest.FreeAddr(t), secretFile, apptest.FreeAddr(t)))})
	if group_of_gateways.NodeOf(h) == nil {
		t.Fatal("no cluster node")
	}
	time.Sleep(1500 * time.Millisecond)
	if group_of_gateways.ClusterOf(h.Gateway).InService() {
		t.Fatal("a node that never reached its group answers ready")
	}
	// It orders no certificate either: the lock of an order waits until the
	// node knows what the group holds (finding F6 of the lab measurement).
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	if err := group_of_gateways.StateOf(h).WaitInStep(ctx); err == nil {
		t.Fatal("a node that never reached its group may take the lock of a certificate order")
	}
}

// A node that is not in service listens all the same and answers 503 on the
// readiness path: a balancer and a person who looks at the server see why
// it is out, not a closed port (finding N3 of the second lab run: a fresh
// node that reached nobody refused every connection on its web ports).
func TestNodeNotInStepListensAndAnswers503(t *testing.T) {
	secretFile := filepath.Join(t.TempDir(), "cluster.secret")
	secret, err := mesh.NewSecret()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(secretFile, []byte(secret+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	h := apptest.New(t, apptest.Options{Listeners: true, Caddyfile: reload_bench.GroupCaddyfile,
		ModuleSettings: group_of_gateways.InGroup(fmt.Sprintf(`{"enabled": true, "listen": %q, "secret_file": %q, "peers": [%q]}`, apptest.FreeAddr(t), secretFile, apptest.FreeAddr(t)))})
	if d := time.Since(start); d > 8*time.Second {
		t.Fatalf("the web listener of a node that is not in step came up after %s", d)
	}
	req, _ := http.NewRequest("GET", "http://"+h.IngressAddr+"/.schild/readyz", nil)
	req.Host = "shop.example"
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("readiness of a node that is not in step: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("readiness of a node that never reached its group: %d, want 503", resp.StatusCode)
	}
	for path, want := range map[string]struct {
		status int
		body   string
	}{"/readyz": {503, "not ready\n"}, "/healthz": {200, "ok\n"}} {
		resp, err := http.Get("http://" + h.MetricsAddr + path)
		if err != nil {
			t.Fatal(err)
		}
		body, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if err != nil || resp.StatusCode != want.status || string(body) != want.body {
			t.Fatalf("%s: %d %q %v", path, resp.StatusCode, body, err)
		}
	}
}

// A node that was in step once and restarts alone listens at once, answers
// 503 during the wait and 200 after it (N3: its ports were closed for the
// ten seconds of the wait, and with them the certificate it holds).
func TestNodeThatRestartsAloneListensDuringTheWait(t *testing.T) {
	t.Cleanup(clusterimpl.SetFirstSyncWait(3 * time.Second))
	a, b := group_of_gateways.Pair(t)
	b.H.WaitFor("web-2 is in service", func() bool { return group_of_gateways.ClusterOf(b.H.Gateway).InService() })
	if err := a.H.Stop(); err != nil {
		t.Fatal(err)
	}
	if err := b.H.Stop(); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	h := apptest.New(t, apptest.Options{Dir: b.Dir, Listeners: true, Caddyfile: reload_bench.GroupCaddyfile, ModuleSettings: b.ModuleSettings()})
	listening := time.Since(start)
	ready := func() int {
		req, _ := http.NewRequest("GET", "http://"+h.IngressAddr+"/.schild/readyz", nil)
		req.Host = "shop.example"
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			return 0
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	if listening < 2500*time.Millisecond {
		if got := ready(); got != http.StatusServiceUnavailable {
			t.Fatalf("readiness during the wait: %d, want 503", got)
		}
	} else {
		t.Logf("the start took %s on this machine, the 503 during the wait was not looked at", listening)
	}
	h.WaitFor("web-2 answers ready after the wait", func() bool { return ready() == http.StatusOK })
}

func TestOnlyLocksOfAnOrderWaitForTheGroup(t *testing.T) {
	apptest.Parallel(t)
	for name, want := range map[string]bool{
		"issue_cert_shop.example":                  true,
		"register_acme_account":                    true,
		"register_acme_account_admin@shop.example": true,
		"stek_check":                               false,
		"storage_clean":                            false,
		"ari_abc":                                  false,
	} {
		if got := group_of_gateways.OrderLock(name); got != want {
			t.Errorf("lock %q waits for the group: %v, want %v", name, got, want)
		}
	}
}

// A node that was in step once and finds nobody after a restart serves with
// the state it has, after the wait and not before.
func TestNodeThatWasInStepServesAloneAfterTheWait(t *testing.T) {
	// The claim is "after the wait and not before", so the test measures
	// from before the start: a slow machine (the race detector in CI) may
	// take longer to start the node than the wait itself, and a look "right
	// after the start" would then come after the wait.
	const wait = 3 * time.Second
	t.Cleanup(clusterimpl.SetFirstSyncWait(wait))
	a, b := group_of_gateways.Pair(t)
	b.H.WaitFor("web-2 is in service", func() bool { return group_of_gateways.ClusterOf(b.H.Gateway).InService() })
	if err := group_of_gateways.StateOf(b.H).WaitInStep(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := a.H.Stop(); err != nil {
		t.Fatal(err)
	}
	if err := b.H.Stop(); err != nil {
		t.Fatal(err)
	}
	begun := time.Now()
	b.Start(t)
	if early := group_of_gateways.ClusterOf(b.H.Gateway).InService(); early && time.Since(begun) < wait {
		t.Fatal("web-2 answers ready before the wait although it reached nobody")
	}
	b.H.WaitFor("web-2 serves alone after the wait", func() bool { return group_of_gateways.ClusterOf(b.H.Gateway).InService() })
	if since := time.Since(begun); since < wait {
		t.Fatalf("web-2 serves alone after %s, before the wait of %s", since, wait)
	}
}

// Every handler of the node is registered before its mesh runs: a record,
// a message or a question that arrives in the first moment finds its
// handler, and no handler is added once the mesh runs.
func TestEveryClusterHandlerIsRegisteredBeforeTheMeshRuns(t *testing.T) {
	var before []string
	undo := clusterimpl.SetBeforeMesh(func(s *clusterimpl.ClusterState) {
		if s.Node().Addr() != "" {
			t.Error("the mesh runs before the handlers are registered")
		}
		before = s.Node().Registered()
	})
	nodes := group_of_gateways.NewGroup(t, "web-1")
	nodes[0].Start(t)
	undo()
	for _, want := range []string{"on:incident_blocks", "on:lifts", "on:settings", "on:access", "on:logins", "on:erasure", "tell:counts", "tell:config", "tell:heads", "ask:events", "ask:requests", "ask:metrics"} {
		if !slices.Contains(before, want) {
			t.Errorf("%s is registered only after the mesh started (registered before: %v)", want, before)
		}
	}
	g := nodes[0]
	g.H.WaitFor("the mesh listens", func() bool { return group_of_gateways.NodeOf(g.H).Addr() != "" })
	time.Sleep(300 * time.Millisecond)
	if after := group_of_gateways.NodeOf(g.H).Registered(); !slices.Equal(after, before) {
		t.Errorf("handlers registered after the mesh started:\nbefore %v\nafter  %v", before, after)
	}
}

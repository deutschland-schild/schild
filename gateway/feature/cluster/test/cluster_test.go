//go:build !release

package test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/deutschland-schild/schild/contract/allow"
	"github.com/deutschland-schild/schild/contract/author"
	contract "github.com/deutschland-schild/schild/contract/cluster"
	"github.com/deutschland-schild/schild/contract/decisions"
	"github.com/deutschland-schild/schild/contract/rules"
	"github.com/deutschland-schild/schild/gateway/feature/allowlist/allowlisttest"
	"github.com/deutschland-schild/schild/gateway/feature/behaviour"
	"github.com/deutschland-schild/schild/gateway/feature/cluster"
	clusterimpl "github.com/deutschland-schild/schild/gateway/feature/cluster/internal"
	"github.com/deutschland-schild/schild/gateway/feature/cluster/internal/mesh"
	"github.com/deutschland-schild/schild/gateway/feature/dashboard/dashboardtest"
	"github.com/deutschland-schild/schild/gateway/feature/events/stored_events"
	"github.com/deutschland-schild/schild/gateway/feature/monitoring/monitoringtest"
	"github.com/deutschland-schild/schild/gateway/feature/monitoring/reqring"
	"github.com/deutschland-schild/schild/gateway/feature/storage"
	"github.com/deutschland-schild/schild/gateway/feature/storage/retention"
	"github.com/deutschland-schild/schild/gateway/feature/storage/store"
	"github.com/deutschland-schild/schild/gateway/feature/waf/ruleset"
	"github.com/deutschland-schild/schild/gateway/feature/waf/waftest"
	"github.com/deutschland-schild/schild/gateway/internal/apptest"
	"github.com/deutschland-schild/schild/gateway/internal/apptest/group_of_gateways"
	"github.com/deutschland-schild/schild/gateway/internal/core"
	"github.com/deutschland-schild/schild/gateway/internal/core/caddymodule"
)

func TestGroupBlockActsOnTheOtherNode(t *testing.T) {
	apptest.Parallel(t)
	a, b := group_of_gateways.Pair(t)
	const ip = "203.0.113.50"
	if resp := b.H.Visit("GET", "/", ip, "", ""); resp.StatusCode != 200 {
		t.Fatalf("before the block: %d", resp.StatusCode)
	}
	a.Block(ip, decisions.IncidentOfRecord("S-GROUP-1"), 15*time.Minute)
	b.H.WaitFor("web-2 blocks the address web-1 blocked", func() bool { return b.Blocked(ip) == decisions.IncidentOfRecord("S-GROUP-1") })
	hits := b.H.Hits.Load()
	resp := b.H.Visit("GET", "/", ip, "", "")
	if resp.StatusCode == 200 || b.H.Hits.Load() != hits {
		t.Fatalf("a request of the blocked address on web-2: status %d, reached the app: %v", resp.StatusCode, b.H.Hits.Load() != hits)
	}
	// Another address still passes on web-2.
	if resp := b.H.Visit("GET", "/", "203.0.113.51", "", ""); resp.StatusCode != 200 {
		t.Errorf("another address on web-2: %d", resp.StatusCode)
	}

	// A release on web-2 ends the block on web-1.
	b.H.Login()
	b.Release(t, ip)
	a.H.WaitFor("web-1 ends the block web-2 released", func() bool { return a.Blocked(ip).IsZero() })
	// And it stays ended: no node tells the group the old block again.
	time.Sleep(700 * time.Millisecond)
	if !a.Blocked(ip).IsZero() || !b.Blocked(ip).IsZero() {
		t.Errorf("the released block came back: web-1 %q, web-2 %q", a.Blocked(ip), b.Blocked(ip))
	}
}

func TestGroupBlockNeverBeatsTheOwnAllowlist(t *testing.T) {
	apptest.Parallel(t)
	a, b := group_of_gateways.Pair(t)
	// 192.0.2.10 is on the allowlist of the harness. The engine of web-1
	// holds a block of it all the same (set below it); web-2 must not take
	// it over.
	a.Block("192.0.2.10", decisions.IncidentOfRecord("S-OWN"), 15*time.Minute)
	a.Block("203.0.113.60", decisions.IncidentOfRecord("S-AFTER"), 15*time.Minute)
	b.H.WaitFor("web-2 took the later block", func() bool { return b.Blocked("203.0.113.60") == decisions.IncidentOfRecord("S-AFTER") })
	if got := b.Blocked("192.0.2.10"); !got.IsZero() {
		t.Errorf("web-2 blocks an address of its own allowlist: %q", got)
	}
}

func TestGroupNodeCatchesUpAndKeepsBlocksOverARestart(t *testing.T) {
	apptest.Parallel(t)
	a, b := group_of_gateways.Pair(t)
	a.Block("203.0.113.70", decisions.IncidentOfRecord("S-BEFORE"), 15*time.Minute)
	b.H.WaitFor("web-2 took the block", func() bool { return b.Blocked("203.0.113.70") == decisions.IncidentOfRecord("S-BEFORE") })
	if err := b.H.Stop(); err != nil {
		t.Fatal(err)
	}
	a.Block("203.0.113.71", decisions.IncidentOfRecord("S-WHILE-AWAY"), 15*time.Minute)
	time.Sleep(400 * time.Millisecond)
	b.Start(t)
	// A block under 24 h lives in memory only on a single gateway; in a
	// group the node has it again at once, from its copy.
	if got := b.Blocked("203.0.113.70"); got != decisions.IncidentOfRecord("S-BEFORE") {
		t.Errorf("after the restart web-2 lost the block it had: %q", got)
	}
	b.H.WaitFor("web-2 took the block it missed", func() bool { return b.Blocked("203.0.113.71") == decisions.IncidentOfRecord("S-WHILE-AWAY") })
}

func TestSingleGatewayHasNoCluster(t *testing.T) {
	apptest.Parallel(t)
	h := apptest.New(t, apptest.Options{})
	if group_of_gateways.NodeOf(h) != nil {
		t.Error("a gateway without the block cluster runs a node")
	}
	if _, err := os.Stat(mesh.Dir(filepath.Join(h.Dir, "data"))); !os.IsNotExist(err) {
		t.Errorf("a gateway without the block cluster has a cluster directory: %v", err)
	}
}

// the block cluster without cluster.secret_file is no group: the
// configuration is refused, the gateway does not run alone.
func TestClusterEnabledWithoutSecretFileIsRefused(t *testing.T) {
	apptest.Parallel(t)
	h := apptest.New(t, apptest.Options{NewFails: true, ModuleSettings: group_of_gateways.InGroup(fmt.Sprintf(`{"enabled": true, "listen": %q}`, apptest.FreeAddr(t)))})
	if !strings.Contains(h.NewErr.Error(), "cluster.secret_file") {
		t.Errorf("the error does not name the cause: %v", h.NewErr)
	}
}

// The whole group from files a deployment writes: the same secret and the
// same peers on both nodes, no command on either.
func TestGroupFromConfigurationOnly(t *testing.T) {
	apptest.Parallel(t)
	secretFile := filepath.Join(t.TempDir(), "cluster.secret")
	secret, err := mesh.NewSecret()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(secretFile, []byte(secret+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	a := &group_of_gateways.GroupNode{Dir: apptest.ShortDir(t), Addr: apptest.FreeAddr(t), Name: "web-1"}
	b := &group_of_gateways.GroupNode{Dir: apptest.ShortDir(t), Addr: apptest.FreeAddr(t), Name: "web-2"}
	start := func(g *group_of_gateways.GroupNode) {
		g.H = apptest.New(t, apptest.Options{Dir: g.Dir, ModuleSettings: group_of_gateways.InGroup(fmt.Sprintf(`{"enabled": true, "listen": %q, "secret_file": %q, "peers": [%q, %q]}`, g.Addr, secretFile, a.Addr, b.Addr))})
		if group_of_gateways.NodeOf(g.H) == nil {
			t.Fatalf("%s: no cluster node", g.Name)
		}
	}
	start(a)
	start(b)
	a.Block("203.0.113.90", decisions.IncidentOfRecord("S-CONFIG"), 15*time.Minute)
	b.H.WaitFor("web-2 blocks the address web-1 blocked", func() bool { return b.Blocked("203.0.113.90") == decisions.IncidentOfRecord("S-CONFIG") })
	b.Block("203.0.113.91", decisions.IncidentOfRecord("S-BACK"), 15*time.Minute)
	a.H.WaitFor("web-1 blocks the address web-2 blocked", func() bool { return a.Blocked("203.0.113.91") == decisions.IncidentOfRecord("S-BACK") })
}

// A node of a group that cannot be set up or cannot run does not start:
// it never serves alone while its readiness answer says 200. The error
// names the cause and the fix.
func TestClusterThatCannotRunDoesNotStart(t *testing.T) {
	apptest.Parallel(t)
	refused := func(t *testing.T, clusterJSON string, want ...string) {
		t.Helper()
		h := apptest.New(t, apptest.Options{NewFails: true, ModuleSettings: group_of_gateways.InGroup(clusterJSON)})
		for _, w := range want {
			if !strings.Contains(h.NewErr.Error(), w) {
				t.Errorf("the error does not say %q: %v", w, h.NewErr)
			}
		}
	}
	settings := func(listen, secretFile string) string {
		return fmt.Sprintf(`{"enabled": true, "listen": %q, "secret_file": %q}`, listen, secretFile)
	}
	t.Run("missing secret file", func(t *testing.T) {
		refused(t, settings(apptest.FreeAddr(t), filepath.Join(t.TempDir(), "missing")), "cluster.secret_file", "cluster off")
	})
	t.Run("short secret", func(t *testing.T) {
		p := filepath.Join(t.TempDir(), "cluster.secret")
		if err := os.WriteFile(p, []byte("short\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		refused(t, settings(apptest.FreeAddr(t), p), "shorter than 32 bytes", "schild cluster secret")
	})
	t.Run("secret others read", func(t *testing.T) {
		p := group_of_gateways.WriteSecret(t)
		if err := os.Chmod(p, 0o644); err != nil {
			t.Fatal(err)
		}
		refused(t, settings(apptest.FreeAddr(t), p), "chmod 0640")
	})
	t.Run("mesh port taken", func(t *testing.T) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		refused(t, settings(ln.Addr().String(), group_of_gateways.WriteSecret(t)), "cluster.listen", "free the port")
	})
	t.Run("node key others read", func(t *testing.T) {
		dir := apptest.ShortDir(t)
		secret := group_of_gateways.WriteSecret(t)
		g := &group_of_gateways.GroupNode{Dir: dir, Addr: apptest.FreeAddr(t), Name: "web-1", SecretFile: secret}
		g.Start(t)
		if err := g.H.Stop(); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(filepath.Join(g.ClusterDir(), "node.key"), 0o644); err != nil {
			t.Fatal(err)
		}
		h := apptest.New(t, apptest.Options{NewFails: true, Dir: dir, ModuleSettings: g.ModuleSettings()})
		if !strings.Contains(h.NewErr.Error(), "node.key") || !strings.Contains(h.NewErr.Error(), "cluster off") {
			t.Errorf("the error does not name the key and the fix: %v", h.NewErr)
		}
	})
}

func allowed(g *group_of_gateways.GroupNode, ip string) bool {
	lvl, _ := apptest.ModuleOf[*allowlisttest.AllowlistService](g.H.Gateway).Match(netip.MustParseAddr(ip), time.Now())
	return !lvl.IsZero()
}

func TestGroupSharesSettingsAllowlistAndLogins(t *testing.T) {
	apptest.Parallel(t)
	a, b := group_of_gateways.Pair(t)
	ctx := context.Background()

	// A scenario mode set in the dashboard of web-1 holds on web-2.
	mode := "detect"
	if apptest.BehaviourOf(b.H.Gateway).Engine.Mode("path_probing") == mode {
		mode = "block"
	}
	if err := a.H.Module[behaviour.Rules]().ChangeScenarios(ctx, map[string]string{"path_probing": mode}, nil, nil); err != nil {
		t.Fatal(err)
	}
	b.H.WaitFor("web-2 took the scenario mode of web-1", func() bool { return apptest.BehaviourOf(b.H.Gateway).Engine.Mode("path_probing") == mode })

	// The CRS set to detect on web-2 detects on web-1.
	if _, err := b.H.Module[*waftest.WAFService]().SetEnforcementMode(ctx, rules.RepoCRS, rules.EnforcementDetect, false, ruleset.Actor{Kind: author.Dashboard}); err != nil {
		t.Fatal(err)
	}
	a.H.WaitFor("web-1 took the CRS mode of web-2", func() bool {
		return a.H.Module[*waftest.WAFService]().EnforcementMode(rules.RepoCRS) == rules.EnforcementDetect
	})
	// And the change of web-1 before stands on both: the later value holds
	// the earlier one.
	if apptest.BehaviourOf(a.H.Gateway).Engine.Mode("path_probing") != mode || apptest.BehaviourOf(b.H.Gateway).Engine.Mode("path_probing") != mode {
		t.Error("the second change took the first one back")
	}

	// An own address added on web-1 passes on web-2.
	if err := apptest.DatabaseOf(a.H.Gateway).AddAllow(ctx, &store.AllowEntry{IP: "198.51.100.77", Label: "office", Level: allow.NoBlock, Expires: allow.Never, CreatedAt: time.Now(), Source: author.Dashboard}); err != nil {
		t.Fatal(err)
	}
	b.H.WaitFor("web-2 allows the address web-1 allowed", func() bool { return allowed(b, "198.51.100.77") })

	// The first password is set on web-1; web-2 knows the user and the session.
	a.H.Login()
	b.H.WaitFor("web-2 knows the user of web-1", func() bool { return dashboardtest.NewStoredAccounts(apptest.DatabaseOf(b.H.Gateway)).HasUsers(ctx) })
	b.H.Client, b.H.CSRF = a.H.Client, a.H.CSRF
	b.H.WaitFor("the session of web-1 holds on web-2", func() bool {
		req, _ := http.NewRequest("GET", b.H.Dash.URL+"/api/v0/overview", nil)
		for _, c := range a.H.Client.Jar.Cookies(mustURL(a.H.Dash.URL)) {
			req.AddCookie(c)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			return false
		}
		resp.Body.Close()
		return resp.StatusCode == 200
	})
}

func TestGroupErasesAnAddressOnEveryNode(t *testing.T) {
	apptest.Parallel(t)
	a, b := group_of_gateways.Pair(t)
	ctx := context.Background()
	const ip = "203.0.113.120"
	if err := apptest.DatabaseOf(b.H.Gateway).AddAllow(ctx, &store.AllowEntry{IP: "198.51.100.88", Label: "stays", Level: allow.NoBlock, Expires: allow.Never, CreatedAt: time.Now(), Source: author.Dashboard}); err != nil {
		t.Fatal(err)
	}
	a.H.WaitFor("web-1 took the allowlist", func() bool { return allowed(a, "198.51.100.88") })
	// web-2 has events of the address, and the block web-1 set.
	b.H.Visit("GET", "/?q=<script>alert(1)</script>", ip, "", "")
	b.H.Flush()
	a.Block(ip, decisions.IncidentOfRecord("S-ERASE"), 15*time.Minute)
	b.H.WaitFor("web-2 blocks the address", func() bool { return b.Blocked(ip) == decisions.IncidentOfRecord("S-ERASE") })
	if n := eventsOf(t, b, ip); n == 0 {
		t.Fatal("web-2 holds no event of the address before the erasure")
	}

	a.H.Login()
	if code, body := a.H.API("POST", "/privacy/delete", map[string]any{"ip": ip, "confirm": true}); code != 200 {
		t.Fatalf("erasure on web-1: %d %s", code, body)
	}
	b.H.WaitFor("web-2 erased the events of the address", func() bool { return eventsOf(t, b, ip) == 0 })
	b.H.WaitFor("web-2 ended the block of the address", func() bool { return b.Blocked(ip).IsZero() })
	// The erasure lifts the block it ends, as a record of its own next to
	// the erasure record: one lift for the incident web-1 held.
	for _, g := range []*group_of_gateways.GroupNode{a, b} {
		g := g
		g.H.WaitFor(g.Name+" holds the lift of the erased client's block", func() bool { return holds(t, g, contract.ClassLifts, "S-ERASE") })
	}
	// Nothing else went with it.
	if !allowed(b, "198.51.100.88") || !allowed(a, "198.51.100.88") {
		t.Error("the erasure took an allowlist entry of another address")
	}
	// A node that was away erases when it returns.
	const late = "203.0.113.121"
	b.H.Visit("GET", "/?q=<script>alert(2)</script>", late, "", "")
	b.H.Flush()
	if eventsOf(t, b, late) == 0 {
		t.Fatal("no event of the second address")
	}
	if err := b.H.Stop(); err != nil {
		t.Fatal(err)
	}
	if code, body := a.H.API("POST", "/privacy/delete", map[string]any{"ip": late, "confirm": true}); code != 200 {
		t.Fatalf("erasure on web-1: %d %s", code, body)
	}
	b.Start(t)
	b.H.WaitFor("web-2 erased after its return", func() bool { return eventsOf(t, b, late) == 0 })
}

// A gateway that ran alone brings what it holds into the group it joins:
// its entries are added, the group's stay, nothing is lost on either side.
func TestJoiningNodeAddsWhatItHoldsToTheGroup(t *testing.T) {
	apptest.Parallel(t)
	nodes := group_of_gateways.NewGroup(t, "web-1", "web-2")
	a, b := nodes[0], nodes[1]
	ctx := context.Background()
	a.Start(t)
	if err := apptest.DatabaseOf(a.H.Gateway).AddAllow(ctx, &store.AllowEntry{IP: "198.51.100.1", Label: "of the group", Level: allow.NoBlock, Expires: allow.Never, CreatedAt: time.Now(), Source: author.Dashboard}); err != nil {
		t.Fatal(err)
	}
	// web-2 ran alone before, with an allowlist of its own.
	solo := apptest.New(t, apptest.Options{Dir: b.Dir})
	if err := apptest.DatabaseOf(solo.Gateway).AddAllow(ctx, &store.AllowEntry{IP: "198.51.100.2", Label: "of web-2 alone", Level: allow.NoBlock, Expires: allow.Never, CreatedAt: time.Now(), Source: author.Dashboard}); err != nil {
		t.Fatal(err)
	}
	if err := solo.Stop(); err != nil {
		t.Fatal(err)
	}
	a.H.WaitFor("the mesh of web-1 listens", func() bool { return group_of_gateways.NodeOf(a.H).Addr() != "" })
	b.Start(t)
	for _, g := range []*group_of_gateways.GroupNode{a, b} {
		g.H.WaitFor(g.Name+" allows the address of the group and the one web-2 brought", func() bool {
			return allowed(g, "198.51.100.1") && allowed(g, "198.51.100.2")
		})
	}
}

func mustURL(s string) *url.URL {
	u, err := url.Parse(s)
	if err != nil {
		panic(err)
	}
	return u
}

func eventsOf(t *testing.T, g *group_of_gateways.GroupNode, ip string) int {
	t.Helper()
	rows, err := stored_events.EventsByIP(context.Background(), apptest.DatabaseOf(g.H.Gateway), ip, 50)
	if err != nil {
		t.Fatal(err)
	}
	return len(rows)
}

// A node of a group answers the balancer's health check with 503 while it
// drains, and still serves the requests that reach it; then it stops.
func TestGroupNodeDrains(t *testing.T) {
	const caddyfile = "{\n\tauto_https off\n\tshutdown_delay 2s\n\tgrace_period 5s\n}\n\nhttp://:{port} {\n\tschild\n\treverse_proxy {backend}\n}\n"
	addr := apptest.FreeAddr(t)
	h := apptest.New(t, apptest.Options{Listeners: true, Caddyfile: caddyfile, ModuleSettings: group_of_gateways.InGroup(fmt.Sprintf(`{"enabled": true, "listen": %q, "secret_file": %q}`, addr, group_of_gateways.WriteSecret(t)))})
	ready := func() int {
		resp, err := http.Get("http://" + h.IngressAddr + "/.schild/readyz")
		if err != nil {
			return 0
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	page := func() int {
		req, _ := http.NewRequest("GET", "http://"+h.IngressAddr+"/", nil)
		req.Host = "shop.example"
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			return 0
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	h.WaitFor("the node is in service", func() bool { return ready() == 200 })
	// Before the stop an answer leaves the connection open, as usual.
	closes := func() bool {
		req, _ := http.NewRequest("GET", "http://"+h.IngressAddr+"/", nil)
		req.Host = "shop.example"
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		return resp.Close
	}
	if closes() {
		t.Fatal("an answer of a node in service asks to close the connection")
	}
	h.Gateway.Drain()
	h.WaitFor("the readiness answer turns to 503", func() bool { return ready() == 503 })
	// During the delay every answer asks the client to close: a client
	// that keeps its connection open leaves before the node stops.
	if !closes() {
		t.Fatal("an answer during the drain delay does not carry Connection: close")
	}
	if got := page(); got != 200 {
		t.Errorf("a request during the drain delay: %d, want it served", got)
	}
	stopped := make(chan error, 1)
	go func() { stopped <- h.Stop() }()
	// A client that keeps its connection open and does what the answers ask
	// (close, then connect again) loses no request across the stop: every
	// request is answered until the node refuses new connections.
	kept := &http.Client{Transport: &http.Transport{MaxIdleConnsPerHost: 1}, Timeout: 5 * time.Second}
	answered, cut := 0, ""
	// reused: the request that was cut ran on a connection the client had
	// kept; sinceConn: how long that connection existed when it was cut.
	var reused bool
	var sinceConn time.Duration
	for cut == "" {
		req, _ := http.NewRequest("GET", "http://"+h.IngressAddr+"/", nil)
		req.Host = "shop.example"
		var got httptrace.GotConnInfo
		var gotAt time.Time
		req = req.WithContext(httptrace.WithClientTrace(req.Context(), &httptrace.ClientTrace{GotConn: func(i httptrace.GotConnInfo) { got, gotAt = i, time.Now() }}))
		resp, err := kept.Do(req)
		switch {
		case err == nil:
			_, _ = io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
			answered++
			time.Sleep(20 * time.Millisecond)
		case strings.Contains(err.Error(), "connection refused"):
			cut = "refused"
		default:
			cut, reused = err.Error(), got.Reused
			if !gotAt.IsZero() {
				sinceConn = time.Since(gotAt)
			}
		}
		if answered > 2000 {
			cut = "never stopped"
		}
	}
	if cut != "refused" {
		// The one case that is no loss: a connection made in the instant
		// the node closed its listener. The kernel had taken it, the node
		// never did, and every connection after it is refused. That is the
		// end of the node as a client sees it, like a refused connection;
		// behind a balancer no new connection comes at that moment, the
		// node left its pool a delay ago. A connection the client had kept,
		// or one the node held for a while, must never end this way.
		next, _ := http.NewRequest("GET", "http://"+h.IngressAddr+"/", nil)
		next.Host = "shop.example"
		_, nerr := kept.Do(next)
		atClose := !reused && sinceConn < 500*time.Millisecond && nerr != nil && strings.Contains(nerr.Error(), "connection refused")
		if !atClose {
			t.Errorf("a request on a kept connection was lost across the stop: %s after %d answers (connection reused: %v, %s old; the next request: %v)", cut, answered, reused, sinceConn, nerr)
		} else {
			t.Logf("the last connection was made as the listener closed (%s after %d answers, %s old); the next is refused", cut, answered, sinceConn)
		}
	}
	if answered < 10 {
		t.Errorf("only %d requests were answered during the drain delay", answered)
	}
	select {
	case err := <-stopped:
		if err != nil {
			t.Errorf("stop after the drain: %v", err)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("the node did not stop after its drain delay")
	}
	if got := page(); got != 0 {
		t.Errorf("the node still answers after it stopped: %d", got)
	}
}

func TestSingleGatewayStopsWithoutDrainDelay(t *testing.T) {
	h := apptest.New(t, apptest.Options{Listeners: true})
	start := time.Now()
	if err := h.Stop(); err != nil {
		t.Fatal(err)
	}
	if d := time.Since(start); d > 8*time.Second {
		t.Errorf("a single gateway took %s to stop", d)
	}
}

// A limit counts for the group: a client that takes turns between the
// nodes gets the limit once, not once per node.
func TestGroupLimitCountsAcrossNodes(t *testing.T) {
	apptest.Parallel(t)
	limit := map[string]string{"behaviour": `{"rate_limits": [{"id": "api", "route": "/api/**", "limit": 20, "window": "1m", "burst": 20, "mode": "block"}]}`}
	nodes := group_of_gateways.NewGroup(t, "web-1", "web-2")
	a, b := nodes[0], nodes[1]
	start := func(g *group_of_gateways.GroupNode) {
		g.MoreSettings = limit
		g.H = apptest.New(t, apptest.Options{Dir: g.Dir, ModuleSettings: g.ModuleSettings()})
	}
	start(a)
	a.H.WaitFor("the mesh of web-1 listens", func() bool { return group_of_gateways.NodeOf(a.H).Addr() != "" })
	start(b)
	a.H.WaitFor("the nodes reach each other", func() bool { return group_of_gateways.NodeOf(a.H).Synced() && group_of_gateways.NodeOf(b.H).Synced() })
	time.Sleep(1500 * time.Millisecond)
	const ip = "203.0.113.150"
	passed, limited := 0, 0
	// 4 requests a second for 15 s, taking turns: 60 requests, the limit is 20.
	for i := 0; i < 60; i++ {
		g := a
		if i%2 == 1 {
			g = b
		}
		switch resp := g.H.Visit("GET", "/api/items", ip, "", ""); resp.StatusCode {
		case 200:
			passed++
		case 429:
			limited++
		default:
			t.Fatalf("request %d: %d", i, resp.StatusCode)
		}
		time.Sleep(250 * time.Millisecond)
	}
	// 20 at the start, 5 more refilled in 15 s, and what two nodes take in
	// the second a count travels.
	if passed > 20+5+8 {
		t.Errorf("%d requests passed, %d were limited: the limit of 20 a minute counted per node", passed, limited)
	}
	if passed < 20 {
		t.Errorf("only %d requests passed: the group is stricter than the limit", passed)
	}
}

const attack = "/?q=<script>alert(document.cookie)</script>"

func requestsOf(t *testing.T, g *group_of_gateways.GroupNode, ip string) int {
	t.Helper()
	if apptest.RequestsOf(g.H.Gateway) == nil {
		t.Fatal("no request ring")
	}
	apptest.RingOf(g.H.Gateway).Flush()
	recs, err := apptest.RequestsOf(g.H.Gateway).ByIP(context.Background(), netip.MustParseAddr(ip), 50, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	return len(recs)
}

// What happens on one node is in the store of the other: events, the
// incident of a stopped request, and the single requests.
func TestGroupSharesEventsIncidentsAndRequests(t *testing.T) {
	apptest.Parallel(t)
	a, b := group_of_gateways.Pair(t)
	ctx := context.Background()
	const ip = "203.0.113.160"
	if resp := a.H.Visit("GET", attack, ip, "", ""); resp.StatusCode == 200 {
		t.Fatal("the attack passed on web-1")
	}
	a.H.Visit("GET", "/impressum", ip, "", "")
	a.H.Flush()
	rows, err := stored_events.EventsByIP(ctx, apptest.DatabaseOf(a.H.Gateway), ip, 50)
	if err != nil || len(rows) == 0 {
		t.Fatalf("web-1 holds no event of its own request: %v", err)
	}
	incident := ""
	for _, r := range rows {
		if !r.Incident.IsZero() {
			incident = r.Incident.String()
		}
	}
	if incident == "" {
		t.Fatal("the stopped request has no incident on web-1")
	}
	b.H.WaitFor("web-2 holds the events of web-1", func() bool { return eventsOf(t, b, ip) == len(rows) })
	b.H.WaitFor("web-2 holds the incident of web-1", func() bool {
		in, err := stored_events.GetIncident(ctx, apptest.DatabaseOf(b.H.Gateway), decisions.IncidentOfRecord(incident))
		return err == nil && in != nil && in.IP == ip
	})
	b.H.WaitFor("web-2 holds the requests web-1 served", func() bool { return requestsOf(t, b, ip) >= 2 })
	// Nothing comes back to web-1 a second time, and web-2 does not hand
	// the events of web-1 on as its own.
	time.Sleep(2500 * time.Millisecond)
	if n := eventsOf(t, a, ip); n != len(rows) {
		t.Errorf("web-1 holds %d events of the address, wrote %d", n, len(rows))
	}
	if n := requestsOf(t, a, ip); n != 2 {
		t.Errorf("web-1 holds %d requests of the address, served 2", n)
	}

	// web-2 is away while web-1 records; it catches up when it returns.
	if err := b.H.Stop(); err != nil {
		t.Fatal(err)
	}
	const later = "203.0.113.161"
	a.H.Visit("GET", attack, later, "", "")
	a.H.Flush()
	want := eventsOf(t, a, later)
	if want == 0 {
		t.Fatal("no event of the second address on web-1")
	}
	b.Start(t)
	b.H.WaitFor("web-2 caught up with the events it missed", func() bool { return eventsOf(t, b, later) == want })

	// An erased address is gone on both, and does not come back with what
	// the other node holds.
	a.H.Login()
	if code, body := a.H.API("POST", "/privacy/delete", map[string]any{"ip": ip, "confirm": true}); code != 200 {
		t.Fatalf("erasure: %d %s", code, body)
	}
	b.H.WaitFor("web-2 erased events and requests of the address", func() bool { return eventsOf(t, b, ip) == 0 && requestsOf(t, b, ip) == 0 })
	time.Sleep(3 * time.Second)
	if eventsOf(t, a, ip) != 0 || eventsOf(t, b, ip) != 0 || requestsOf(t, a, ip) != 0 {
		t.Error("an erased address came back")
	}
	if eventsOf(t, b, later) != want {
		t.Error("the erasure took the events of another address")
	}
}

// A flood of blocks leaves in rounds: every one reaches the other node, and
// none is lost on the way.
func TestGroupBlockFloodArrivesInRounds(t *testing.T) {
	apptest.Parallel(t)
	a, b := group_of_gateways.Pair(t)
	const n = 180
	for i := 0; i < n; i++ {
		a.Block(fmt.Sprintf("198.18.%d.%d", i/200, i%200+1), decisions.IncidentOfRecord(fmt.Sprintf("S-FLOOD-%d", i)), 15*time.Minute)
	}
	b.H.WaitFor("web-2 holds every block of the flood", func() bool {
		for i := 0; i < n; i++ {
			if b.Blocked(fmt.Sprintf("198.18.%d.%d", i/200, i%200+1)).IsZero() {
				return false
			}
		}
		return true
	})
}

// Two entries added to the same list on two nodes at the same moment: both
// stay, on both nodes (the measurement of 2026-11-21 lost the first).
func TestGroupKeepsBothOfTwoChangesToOneList(t *testing.T) {
	apptest.Parallel(t)
	a, b := group_of_gateways.Pair(t)
	ctx := context.Background()
	for i := 0; i < 10; i++ {
		x, y := fmt.Sprintf("198.51.101.%d", i+1), fmt.Sprintf("198.51.102.%d", i+1)
		if err := apptest.DatabaseOf(a.H.Gateway).AddAllow(ctx, &store.AllowEntry{IP: x, Label: "a", Level: allow.NoBlock, Expires: allow.Never, CreatedAt: time.Now(), Source: author.Dashboard}); err != nil {
			t.Fatal(err)
		}
		if err := apptest.DatabaseOf(b.H.Gateway).AddAllow(ctx, &store.AllowEntry{IP: y, Label: "b", Level: allow.NoBlock, Expires: allow.Never, CreatedAt: time.Now(), Source: author.Dashboard}); err != nil {
			t.Fatal(err)
		}
	}
	for _, g := range []*group_of_gateways.GroupNode{a, b} {
		g.H.WaitFor(g.Name+" allows all twenty addresses", func() bool {
			for i := 0; i < 10; i++ {
				if !allowed(g, fmt.Sprintf("198.51.101.%d", i+1)) || !allowed(g, fmt.Sprintf("198.51.102.%d", i+1)) {
					return false
				}
			}
			return true
		})
	}
}

// A cut, a change on each side, the cut healed: what either side added
// holds on both, a login of either side holds, and two settings changed on
// different sides both stand (the kill criterion the measurement hit). The
// cut is a stop: web-1 changes while web-2 is down, then web-2 changes
// alone while web-1 is down, then both run again.
func TestGroupMergesBothSidesOfACut(t *testing.T) {
	apptest.Parallel(t)
	a, b := group_of_gateways.Pair(t)
	ctx := context.Background()
	a.H.Login()
	b.H.WaitFor("web-2 knows the user", func() bool { return dashboardtest.NewStoredAccounts(apptest.DatabaseOf(b.H.Gateway)).HasUsers(ctx) })
	// The sessions as the browsers keep them: a restart makes a new harness.
	sessions := map[string][]*http.Cookie{}
	keep := func(g *group_of_gateways.GroupNode) { sessions[g.Name] = g.H.Client.Jar.Cookies(mustURL(g.H.Dash.URL)) }
	keep(a)
	add := func(g *group_of_gateways.GroupNode, ip string) {
		if err := apptest.DatabaseOf(g.H.Gateway).AddAllow(ctx, &store.AllowEntry{IP: ip, Label: g.Name, Level: allow.NoBlock, Expires: allow.Never, CreatedAt: time.Now(), Source: author.Dashboard}); err != nil {
			t.Fatal(err)
		}
	}
	days := func(g *group_of_gateways.GroupNode, events, summaries *int) {
		if err := g.H.Module[storage.Storage]().ChangeRetention(ctx, retention.RetentionRuntimeConfig{EventsDays: events, SummariesDays: summaries}); err != nil {
			t.Fatal(err)
		}
	}
	n := func(v int) *int { return &v }
	if err := b.H.Stop(); err != nil {
		t.Fatal(err)
	}
	add(a, "203.0.113.53")
	days(a, n(11), nil)
	time.Sleep(1200 * time.Millisecond)
	if err := a.H.Stop(); err != nil {
		t.Fatal(err)
	}
	b.Start(t)
	add(b, "203.0.113.54")
	days(b, nil, n(200))
	// A second login, on the side that is cut off.
	b.H.Login()
	keep(b)
	a.Start(t)
	for _, g := range []*group_of_gateways.GroupNode{a, b} {
		g.H.WaitFor(g.Name+" allows the addresses of both sides", func() bool { return allowed(g, "203.0.113.53") && allowed(g, "203.0.113.54") })
		g.H.WaitFor(g.Name+" holds the settings of both sides", func() bool {
			r := g.H.Module[storage.Storage]().Retention()
			return r.EventsDays == 11 && r.SummariesDays == 200
		})
	}
	// Both sessions hold on both nodes.
	for _, who := range []*group_of_gateways.GroupNode{a, b} {
		for _, on := range []*group_of_gateways.GroupNode{a, b} {
			on.H.WaitFor("the session of "+who.Name+" holds on "+on.Name, func() bool {
				req, _ := http.NewRequest("GET", on.H.Dash.URL+"/api/v0/overview", nil)
				for _, c := range sessions[who.Name] {
					req.AddCookie(c)
				}
				resp, err := http.DefaultClient.Do(req)
				if err != nil {
					return false
				}
				resp.Body.Close()
				return resp.StatusCode == 200
			})
		}
	}
}

// Fresh nodes set up by configuration and started together: the first
// password, set on one of them right away, stays (the measurement saw it
// thrown away a second later).
func TestFreshGroupKeepsAWriteMadeRightAfterStart(t *testing.T) {
	apptest.Parallel(t)
	secretFile := filepath.Join(t.TempDir(), "cluster.secret")
	secret, _ := mesh.NewSecret()
	if err := os.WriteFile(secretFile, []byte(secret), 0o600); err != nil {
		t.Fatal(err)
	}
	a := &group_of_gateways.GroupNode{Dir: apptest.ShortDir(t), Addr: apptest.FreeAddr(t), Name: "web-1"}
	b := &group_of_gateways.GroupNode{Dir: apptest.ShortDir(t), Addr: apptest.FreeAddr(t), Name: "web-2"}
	start := func(g *group_of_gateways.GroupNode) {
		g.H = apptest.New(t, apptest.Options{Dir: g.Dir, ModuleSettings: group_of_gateways.InGroup(fmt.Sprintf(`{"enabled": true, "listen": %q, "secret_file": %q, "peers": [%q, %q]}`, g.Addr, secretFile, a.Addr, b.Addr))})
	}
	start(a)
	// Before web-2 exists and before any sync: a node with named peers that
	// reached none does not hold itself for the whole group.
	if group_of_gateways.NodeOf(a.H).Synced() {
		t.Error("a node that reached none of its named peers says it is in step with the group")
	}
	a.H.Login()
	start(b)
	ctx := context.Background()
	b.H.WaitFor("web-2 knows the user set on web-1", func() bool { return dashboardtest.NewStoredAccounts(apptest.DatabaseOf(b.H.Gateway)).HasUsers(ctx) })
	time.Sleep(2 * time.Second)
	if !dashboardtest.NewStoredAccounts(apptest.DatabaseOf(a.H.Gateway)).HasUsers(ctx) || !dashboardtest.NewStoredAccounts(apptest.DatabaseOf(b.H.Gateway)).HasUsers(ctx) {
		t.Fatal("the first password is gone")
	}
	if code, body := a.H.API("GET", "/overview", nil); code != 200 {
		t.Errorf("the session of the setup no longer holds on web-1: %d %s", code, body)
	}
}

// A node that joins with nothing of its own must not hand its empty tables
// to the group: the first node may not have told its users and sessions
// yet (it does so once a second), and would take the empty ones as the
// later change.
func TestJoiningNodeWithNothingDoesNotEmptyTheGroup(t *testing.T) {
	apptest.Parallel(t)
	nodes := group_of_gateways.NewGroup(t, "web-1", "web-2")
	a, b := nodes[0], nodes[1]
	a.Start(t)
	a.H.WaitFor("the mesh of web-1 listens", func() bool { return group_of_gateways.NodeOf(a.H).Addr() != "" })
	// The login and the start of web-2 fall into the same second.
	a.H.Login()
	b.Start(t)
	ctx := context.Background()
	b.H.WaitFor("web-2 took the users of the group", func() bool { return dashboardtest.NewStoredAccounts(apptest.DatabaseOf(b.H.Gateway)).HasUsers(ctx) })
	time.Sleep(1500 * time.Millisecond) // a round of both nodes
	if !dashboardtest.NewStoredAccounts(apptest.DatabaseOf(a.H.Gateway)).HasUsers(ctx) {
		t.Fatal("web-1 lost its users to the empty table of the node that joined")
	}
	if code, body := a.H.API("GET", "/overview", nil); code != 200 {
		t.Errorf("the session on web-1 is gone after web-2 joined: %d %s", code, body)
	}
}

// A node that was away gets the single requests the others served
// meanwhile, once each, and none of an address that was erased while it was
// away.
func TestGroupNodeCatchesUpOnRequestsAfterAnOutage(t *testing.T) {
	apptest.Parallel(t)
	a, b := group_of_gateways.Pair(t)
	const before, missed, erased = "203.0.113.170", "203.0.113.171", "203.0.113.172"
	a.H.Visit("GET", "/a", before, "", "")
	b.H.WaitFor("web-2 holds the request web-1 served", func() bool { return requestsOf(t, b, before) == 1 })

	if err := b.H.Stop(); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		a.H.Visit("GET", fmt.Sprintf("/while-away/%d", i), missed, "", "")
		a.H.Visit("GET", fmt.Sprintf("/erased/%d", i), erased, "", "")
	}
	a.H.WaitFor("web-1 wrote what it served", func() bool { return requestsOf(t, a, missed) == 3 && requestsOf(t, a, erased) == 3 })
	// The address is erased while web-2 is away: web-1 must not hand its
	// requests over when web-2 asks.
	a.H.Login()
	if code, body := a.H.API("POST", "/privacy/delete", map[string]any{"ip": erased, "confirm": true}); code != 200 {
		t.Fatalf("erasure on web-1: %d %s", code, body)
	}

	b.Start(t)
	b.H.WaitFor("web-2 caught up with the requests it missed", func() bool { return requestsOf(t, b, missed) == 3 })
	// A few rounds later: nothing came twice, the request from before the
	// outage did not come again, the erased address did not come at all.
	time.Sleep(2500 * time.Millisecond)
	if n := requestsOf(t, b, missed); n != 3 {
		t.Errorf("web-2 holds %d requests of the address, web-1 served 3", n)
	}
	if n := requestsOf(t, b, before); n != 1 {
		t.Errorf("web-2 holds %d requests from before the outage, web-1 served 1", n)
	}
	if n := requestsOf(t, b, erased); n != 0 {
		t.Errorf("web-2 holds %d requests of an address that was erased while it was away", n)
	}
	if n := requestsOf(t, a, missed); n != 3 {
		t.Errorf("web-1 holds %d requests of the address after web-2 returned, served 3", n)
	}
	if n := group_of_gateways.StateOf(b.H).RequestsMissed(); n != 0 {
		t.Errorf("web-2 counts %d requests as missed", n)
	}

	// And at the receiving end: a request of an erased address that was
	// served before the erasure is not stored, whoever hands it over. One
	// served after it is a new request.
	b.H.WaitFor("web-2 took the erasure", func() bool {
		return !takesForeignRequest(b.H, &reqring.RequestEntry{T: time.Now().Add(-time.Hour).UnixMilli(), Client: netip.MustParseAddr(erased), Host: "shop.example"})
	})
	if !takesForeignRequest(b.H, &reqring.RequestEntry{T: time.Now().Add(-time.Hour).UnixMilli(), Client: netip.MustParseAddr(missed), Host: "shop.example"}) {
		t.Error("web-2 refuses the request of an address that was not erased")
	}
	// What a member hands over is bounded.
	for name, e := range map[string]reqring.RequestEntry{
		"no address":       {T: time.Now().UnixMilli()},
		"from the future":  {T: time.Now().Add(time.Hour).UnixMilli(), Client: netip.MustParseAddr(missed)},
		"older than kept":  {T: time.Now().Add(-100 * 24 * time.Hour).UnixMilli(), Client: netip.MustParseAddr(missed)},
		"a path of 1 MiB":  {T: time.Now().UnixMilli(), Client: netip.MustParseAddr(missed), RawPath: string(make([]byte, 1<<20))},
		"a host too long":  {T: time.Now().UnixMilli(), Client: netip.MustParseAddr(missed), Host: string(make([]byte, 300))},
		"a rule id of 1 k": {T: time.Now().UnixMilli(), Client: netip.MustParseAddr(missed), Rules: [3]string{string(make([]byte, 1024))}},
	} {
		if takesForeignRequest(b.H, &e) {
			t.Errorf("web-2 takes a request with %s", name)
		}
	}
}

// takesForeignRequest reports whether a gateway would store a request a member of its group
// hands over.
func takesForeignRequest(h *apptest.Harness, e *reqring.RequestEntry) bool {
	shared := apptest.ModuleOf[cluster.ProvidesSharedRequests](h.Gateway).SharedRequests()
	return shared.(*monitoringtest.RequestExchange).Takes(e, group_of_gateways.StateOf(h).ErasedAt, time.Now())
}

// A node that was away longer than the log in memory of the others reaches
// gets everything all the same, from their request stores on disk: once
// each, also what a node served before it restarted itself.
func TestGroupNodeCatchesUpFromDiskAfterALongOutage(t *testing.T) {
	defer clusterimpl.SetRequestsLog(4)() // four requests in memory: the rest has to come from disk
	a, b := group_of_gateways.Pair(t)
	const before, away1, away2, after = "203.0.113.180", "203.0.113.181", "203.0.113.182", "203.0.113.183"
	a.H.Visit("GET", "/before", before, "", "")
	b.H.WaitFor("web-2 holds the request web-1 served", func() bool { return requestsOf(t, b, before) == 1 })

	if err := b.H.Stop(); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 20; i++ {
		a.H.Visit("GET", fmt.Sprintf("/away/%d", i), away1, "", "")
	}
	a.H.WaitFor("web-1 wrote what it served", func() bool { return requestsOf(t, a, away1) == 20 })
	// web-1 restarts while web-2 is still away: its log in memory is gone,
	// its numbers go on above the old ones.
	if err := a.H.Stop(); err != nil {
		t.Fatal(err)
	}
	a.Start(t)
	for i := 0; i < 20; i++ {
		a.H.Visit("GET", fmt.Sprintf("/away-again/%d", i), away2, "", "")
	}
	a.H.WaitFor("web-1 wrote what it served after its restart", func() bool { return requestsOf(t, a, away2) == 20 })

	b.Start(t)
	b.H.WaitFor("web-2 caught up with all 40 requests it missed", func() bool {
		return requestsOf(t, b, away1) == 20 && requestsOf(t, b, away2) == 20
	})
	a.H.Visit("GET", "/after", after, "", "")
	b.H.WaitFor("web-2 goes on with what web-1 serves now", func() bool { return requestsOf(t, b, after) == 1 })
	// A few rounds later nothing came twice, on either node.
	time.Sleep(2500 * time.Millisecond)
	for ip, want := range map[string]int{before: 1, away1: 20, away2: 20, after: 1} {
		if n := requestsOf(t, b, ip); n != want {
			t.Errorf("web-2 holds %d requests of %s, web-1 served %d", n, ip, want)
		}
		if n := requestsOf(t, a, ip); n != want {
			t.Errorf("web-1 holds %d requests of %s, it served %d", n, ip, want)
		}
	}
	if n := group_of_gateways.StateOf(b.H).RequestsMissed(); n != 0 {
		t.Errorf("web-2 counts %d numbers as gone for good", n)
	}
}

// Blocks that arrive from another node while this node compares its own
// must never be taken for blocks that ended early here: a node once lifted
// such a block for the whole group (finding of the measurement: an unblock
// on the other node answered "already unblocked").
func TestGroupNeverLiftsABlockThatJustArrived(t *testing.T) {
	apptest.Parallel(t)
	a, b := group_of_gateways.Pair(t)
	const n = 300
	for i := 0; i < n; i++ {
		a.Block(fmt.Sprintf("198.19.%d.%d", i/200, i%200+1), decisions.IncidentOfRecord(fmt.Sprintf("S-ARRIVE-%d", i)), 15*time.Minute)
		if i%10 == 0 {
			time.Sleep(7 * time.Millisecond) // arrivals spread over many rounds of web-2
		}
	}
	all := func(g *group_of_gateways.GroupNode) int {
		c := 0
		for i := 0; i < n; i++ {
			if !g.Blocked(fmt.Sprintf("198.19.%d.%d", i/200, i%200+1)).IsZero() {
				c++
			}
		}
		return c
	}
	b.H.WaitFor("web-2 holds every block", func() bool { return all(b) == n })
	time.Sleep(1500 * time.Millisecond)
	if got := all(a); got != n {
		t.Errorf("web-1 runs %d of the %d blocks it set: another node lifted the rest", got, n)
	}
	if got := all(b); got != n {
		t.Errorf("web-2 runs %d of %d blocks", got, n)
	}
}

// A node of a group makes no keys of the browser check of its own at its
// start: the group rotates them, once, on the node that keeps its tasks,
// and the keys before stay valid next to the new ones. The background task
// is paused (look <= 0) while web-2 restarts so the initial periodic run
// cannot fire before or during the restart check, then switched to a second
// right after to trigger the group's rotation deterministically.
func TestGroupNodeDoesNotRotateBrowserCheckKeysAtItsStart(t *testing.T) {
	t.Cleanup(apptest.SetHumanCheckKeysLook(0))
	a, b := group_of_gateways.Pair(t)
	// The whole state, not the two keys alone: its fields are entries that
	// arrive one by one. A node that is not the one that hands the first
	// keys over takes the group's value of every entry it never brought in
	// step. Aged on web-1 before the group's time of the keys reached it,
	// the time web-1 set was replaced by the group's, and web-2 never saw
	// it (the test then waited a minute for nothing: issue #57).
	b.H.WaitFor("both nodes run the browser check of the group, every field of it", func() bool {
		x, y := apptest.HumanCheckOf(t, a.H.Gateway).Current(), apptest.HumanCheckOf(t, b.H.Gateway).Current()
		if x == nil || y == nil {
			return false
		}
		xs, xerr := json.Marshal(x)
		ys, yerr := json.Marshal(y)
		return xerr == nil && yerr == nil && string(xs) == string(ys)
	})
	key := string(apptest.HumanCheckOf(t, a.H.Gateway).Current().ClearanceKey)
	// The keys age two days on both nodes; the background task is paused,
	// so only a startup rotation could change them.
	old := time.Now().UTC().Add(-48 * time.Hour)
	if err := group_of_gateways.AgeHumanCheckKeys(context.Background(), a.H.Gateway, old); err != nil {
		t.Fatal(err)
	}
	b.H.WaitFor("web-2 holds the aged keys", func() bool {
		st := apptest.HumanCheckOf(t, b.H.Gateway).Current()
		return st.KeysRotatedAt.Equal(old)
	})
	if err := b.H.Stop(); err != nil {
		t.Fatal(err)
	}
	b.Start(t)
	// At its start web-2 runs the keys it held, never keys it made itself.
	if got := string(apptest.HumanCheckOf(t, b.H.Gateway).Current().ClearanceKey); got != key {
		t.Fatal("web-2 rotated the keys at its start, on its own")
	}
	// Now enable the task so the group rotates them once: both nodes end
	// with the same new keys, and the keys before stay valid next to them.
	apptest.SetHumanCheckKeysLook(time.Second)
	for _, g := range []*group_of_gateways.GroupNode{a, b} {
		g.H.WaitFor(g.Name+" runs the keys the group rotated", func() bool {
			st := apptest.HumanCheckOf(t, g.H.Gateway).Current()
			return string(st.ClearanceKey) != key && string(st.PrevClearanceKey) == key
		})
	}
	b.H.WaitFor("both nodes run the same new keys", func() bool {
		return string(apptest.HumanCheckOf(t, a.H.Gateway).Current().ClearanceKey) == string(apptest.HumanCheckOf(t, b.H.Gateway).Current().ClearanceKey)
	})
}

// A group secret that became known is replaced server by server: the new
// secret file and a restart, nothing else. Each server leaves the old group
// and enters the new one with what it held, so nothing the group shared is
// lost on the way, and what a server sets while the others still run the
// old group reaches them when they follow.
func TestNewGroupSecretServerByServerKeepsTheState(t *testing.T) {
	t.Cleanup(clusterimpl.SetFirstSyncWait(1500 * time.Millisecond))
	// Two groups run in this process for a while (see OneGroupHashKey).
	t.Cleanup(group_of_gateways.OneGroupHashKey())
	dir := apptest.ShortDir(t)
	write := func(name string) string {
		secret, err := mesh.NewSecret()
		if err != nil {
			t.Fatal(err)
		}
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(secret+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	oldSecret, newSecret := write("old.secret"), write("new.secret")
	a := &group_of_gateways.GroupNode{Dir: apptest.ShortDir(t), Addr: apptest.FreeAddr(t), Name: "web-1"}
	b := &group_of_gateways.GroupNode{Dir: apptest.ShortDir(t), Addr: apptest.FreeAddr(t), Name: "web-2"}
	start := func(g *group_of_gateways.GroupNode, secretFile string) {
		g.H = apptest.New(t, apptest.Options{Dir: g.Dir, ModuleSettings: group_of_gateways.InGroup(fmt.Sprintf(`{"enabled": true, "listen": %q, "secret_file": %q, "peers": [%q, %q]}`, g.Addr, secretFile, a.Addr, b.Addr))})
		if group_of_gateways.NodeOf(g.H) == nil {
			t.Fatalf("%s: no cluster node", g.Name)
		}
	}
	renew := func(g *group_of_gateways.GroupNode) {
		if err := g.H.Stop(); err != nil {
			t.Fatal(err)
		}
		start(g, newSecret)
	}
	start(a, oldSecret)
	start(b, oldSecret)
	oldGroup := group_of_gateways.NodeOf(a.H).Group()
	a.Block("203.0.113.180", decisions.IncidentOfRecord("S-BEFORE"), 15*time.Minute)
	b.H.WaitFor("web-2 holds the block of the old group", func() bool { return b.Blocked("203.0.113.180") == decisions.IncidentOfRecord("S-BEFORE") })

	b.H.WaitFor("web-2 is in service in the old group", func() bool { return group_of_gateways.ClusterOf(b.H.Gateway).InService() })
	// web-2 goes first. It is alone in the new group and keeps what it held.
	renew(b)
	if g := group_of_gateways.NodeOf(b.H).Group(); g == oldGroup {
		t.Fatal("the new secret made no new group")
	}
	// It was in step with the old group and carries that along: alone in
	// the new one it serves after the wait, like a node that finds nobody.
	b.H.WaitFor("web-2 serves alone in the new group", func() bool { return group_of_gateways.ClusterOf(b.H.Gateway).InService() })
	if got := b.Blocked("203.0.113.180"); got != decisions.IncidentOfRecord("S-BEFORE") {
		t.Fatalf("web-2 lost the block of the old group over the change: %q", got)
	}
	b.Block("203.0.113.181", decisions.IncidentOfRecord("S-BETWEEN"), 15*time.Minute)
	a.Block("203.0.113.182", decisions.IncidentOfRecord("S-OLD-SIDE"), 15*time.Minute)
	// A node of the old group takes nothing of the new one, and the other way round.
	time.Sleep(2 * time.Second)
	if !a.Blocked("203.0.113.181").IsZero() || !b.Blocked("203.0.113.182").IsZero() {
		t.Fatal("a block crossed between the old and the new group")
	}
	if a.Blocked("203.0.113.180") != decisions.IncidentOfRecord("S-BEFORE") || a.Blocked("203.0.113.182") != decisions.IncidentOfRecord("S-OLD-SIDE") {
		t.Fatal("web-1, still in the old group, lost a block when web-2 left")
	}

	// web-1 follows: both are in the new group and hold everything.
	renew(a)
	if group_of_gateways.NodeOf(a.H).Group() != group_of_gateways.NodeOf(b.H).Group() {
		t.Fatal("the two servers ended in different groups")
	}
	for _, g := range []*group_of_gateways.GroupNode{a, b} {
		for ip, incident := range map[string]string{"203.0.113.180": "S-BEFORE", "203.0.113.181": "S-BETWEEN", "203.0.113.182": "S-OLD-SIDE"} {
			g.H.WaitFor(g.Name+" blocks "+ip+" in the new group", func() bool { return g.Blocked(ip) == decisions.IncidentOfRecord(incident) })
		}
	}
}

// "Freigeben" on another node works from the moment that node holds the
// block: it does not wait for the incident, which follows with the events of
// the node that blocked (finding F2 of the lab measurement).
func TestUnblockOnAnotherNodeAsSoonAsItHoldsTheBlock(t *testing.T) {
	apptest.Parallel(t)
	a, b := group_of_gateways.Pair(t)
	b.H.Login()
	for i, incident := range []string{"K7QM-4XWA", "K7QM-4XWB", "K7QM-4XWC", "K7QM-4XWD", "K7QM-4XWE"} {
		ip := fmt.Sprintf("203.0.113.%d", 210+i)
		a.Block(ip, decisions.IncidentOfRecord(incident), 15*time.Minute)
		b.H.WaitFor("web-2 holds the block "+incident, func() bool { return b.Blocked(ip) == decisions.IncidentOfRecord(incident) })
		if code, body := b.H.API("POST", "/incidents/"+incident+"/unblock", map[string]any{}); code != 200 {
			t.Fatalf("unblock of %s on web-2 right after the block arrived: %d %s", incident, code, body)
		}
		a.H.WaitFor("web-1 serves "+ip+" again", func() bool { return a.Blocked(ip).IsZero() })
		if got := b.Blocked(ip); !got.IsZero() {
			t.Fatalf("web-2 still blocks %s after its own unblock (%s)", ip, got)
		}
	}
}

// The same in the moment the block starts there: its incident is stored by
// then, and the release ends the block on both nodes.
func TestUnblockOnAnotherNodeInTheMomentTheBlockStarts(t *testing.T) {
	a, b := group_of_gateways.Pair(t)
	b.H.Login()
	const ip = "203.0.113.215"
	incident := decisions.IncidentOfRecord("K7QM-4XWF")
	type answer struct {
		code int
		body string
	}
	answers := make(chan answer, 1)
	defer apptest.SetTestBlockRuns(func(x *core.Gateway, in decisions.Incident) {
		if x != b.H.Gateway || in != incident {
			return
		}
		code, body := b.H.API("POST", "/incidents/"+incident.String()+"/unblock", map[string]any{})
		answers <- answer{code, fmt.Sprintf("%s", body)}
	})()
	a.Block(ip, incident, 15*time.Minute)
	select {
	case got := <-answers:
		if got.code != 200 {
			t.Fatalf("unblock on web-2 while the block starts: %d %s", got.code, got.body)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("the block did not reach web-2")
	}
	a.H.WaitFor("web-1 serves "+ip+" again", func() bool { return a.Blocked(ip).IsZero() })
	b.H.WaitFor("web-2 serves "+ip+" again", func() bool { return b.Blocked(ip).IsZero() })
}

// A reload never takes a node out of its group: a config whose module has lost its
// settings is refused with the keys, and the node stays in the group.
func TestReloadWithoutTheSettingsOfTheGroupIsRefused(t *testing.T) {
	apptest.Parallel(t)
	h := apptest.New(t, apptest.Options{ModuleSettings: group_of_gateways.InGroup(fmt.Sprintf(`{"enabled": true, "listen": %q, "secret_file": %q}`, apptest.FreeAddr(t), group_of_gateways.WriteSecret(t)))})
	_, err := h.Gateway.CheckLoad(t.Context(), h.Settings, nil, apptest.LoadModules(t, caddymodule.Modules()))
	var startOnly *core.StartOnlyError
	if !errors.As(err, &startOnly) {
		t.Fatalf("got %v, want a StartOnlyError", err)
	}
	for _, key := range []string{"cluster.enabled", "cluster.listen", "cluster.secret_file"} {
		if !strings.Contains(err.Error(), key) {
			t.Errorf("the error does not name %s: %v", key, err)
		}
	}
	if group_of_gateways.ClusterOf(h.Gateway) == nil {
		t.Error("the node left its group")
	}
}

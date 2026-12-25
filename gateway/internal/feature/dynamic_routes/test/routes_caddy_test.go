//go:build !release

package test

import (
	"context"
	"encoding/json"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/deutschland-schild/schild/contract/routes"
	"github.com/deutschland-schild/schild/gateway/internal/apptest"
	"github.com/deutschland-schild/schild/gateway/internal/apptest/group_of_gateways"
	"github.com/deutschland-schild/schild/gateway/internal/apptest/reload_bench"
	"github.com/deutschland-schild/schild/gateway/internal/core/caddy_config"
	"github.com/deutschland-schild/schild/gateway/internal/feature/storage/store"
)

// A single gateway cannot write schild.db: the call is refused, and the
// route it loaded for the call does not run. A removal likewise: the route
// goes on.
func TestRouteCallThatIsNotStoredRunsNothing(t *testing.T) {
	b := reload_bench.StartReloadBench(t, reload_bench.GroupCaddyfile)
	ctx := context.Background()
	if err := apptest.DynamicRoutesOf(b.Gateway).Put(ctx, reload_bench.BenchRoute(b, "first")); err != nil {
		t.Fatal(err)
	}
	unblock := blockStoredRoutes(t, b.Data())
	if err := apptest.DynamicRoutesOf(b.Gateway).Put(ctx, reload_bench.BenchRoute(b, "extra")); RouteCode(err) != RouteNotStored {
		t.Fatalf("a route whose file is not written: %v, want a refusal with the code %s", err, RouteNotStored)
	}
	if _, held, _ := apptest.DynamicRoutesOf(b.Gateway).Get("extra"); held || b.Served("extra.example") {
		t.Fatalf("the refused route is held: %v, served: %v; want neither", held, b.Served("extra.example"))
	}
	if err := apptest.DynamicRoutesOf(b.Gateway).Delete(ctx, "first"); RouteCode(err) != RouteNotStored {
		t.Fatalf("a removal whose file is not written: %v, want a refusal with the code %s", err, RouteNotStored)
	}
	if _, held, _ := apptest.DynamicRoutesOf(b.Gateway).Get("first"); !held || !b.Served("first.example") {
		t.Fatalf("the route whose removal was refused is held: %v, served: %v; want both", held, b.Served("first.example"))
	}
	unblock()
	if err := apptest.DynamicRoutesOf(b.Gateway).Delete(ctx, "first"); err != nil || b.Served("first.example") {
		t.Fatalf("the removal once the file can be written: %v, still served: %v", err, b.Served("first.example"))
	}
}

// A gateway of a group cannot write the record of a route: the call is
// refused, the route it loaded for the call does not run, and the other
// gateway never hears of it.
func TestRouteCallWithoutARecordRunsNothing(t *testing.T) {
	nodes := group_of_gateways.NewGroup(t, "web-1", "web-2")
	a, b := nodes[0], nodes[1]
	loads := FakeRouteLoads(filepath.Join(a.Dir, "data"))
	loads.RealLoads()
	noDrain := strings.TrimSuffix(a.ClusterJSON(), "}") + `, "drain": {"delay_s": 0, "grace_s": 1}}`
	a.H = apptest.New(t, apptest.Options{Dir: a.Dir, Listeners: true, Caddyfile: reload_bench.GroupCaddyfile, ModuleSettings: group_of_gateways.InGroup(noDrain)})
	a.H.WaitFor("the mesh of web-1 listens", func() bool { return group_of_gateways.NodeOf(a.H).Addr() != "" })
	b.StartIngress(t)
	group_of_gateways.InService(t, nodes...)
	a.H.WaitFor("the ingress of web-1 runs", func() bool {
		_, err := a.H.Reload()
		return err == nil
	})
	ctx := context.Background()
	served := func(host string) bool {
		t.Helper()
		_, body := apptest.GetHost(t, "http://"+a.H.IngressAddr+"/", host)
		return body == "app ok"
	}
	if err := apptest.DynamicRoutesOf(a.H.Gateway).Put(ctx, reload_bench.TestRoute("first", a.H.Backend.URL)); err != nil || !served("first.example") {
		t.Fatalf("a route: %v, served: %v", err, served("first.example"))
	}
	b.H.WaitFor("web-2 holds the route", func() bool { _, ok, _ := apptest.DynamicRoutesOf(b.H.Gateway).Get("first"); return ok })

	loads.FailPublish(2)
	if err := apptest.DynamicRoutesOf(a.H.Gateway).Put(ctx, reload_bench.TestRoute("extra", a.H.Backend.URL)); RouteCode(err) != RouteNotStored {
		t.Fatalf("a route whose record is not written: %v, want a refusal with the code %s", err, RouteNotStored)
	}
	if _, held, _ := apptest.DynamicRoutesOf(a.H.Gateway).Get("extra"); held || served("extra.example") {
		t.Fatalf("the refused route is held: %v, served: %v; want neither", held, served("extra.example"))
	}
	if err := apptest.DynamicRoutesOf(a.H.Gateway).Delete(ctx, "first"); RouteCode(err) != RouteNotStored {
		t.Fatalf("a removal whose record is not written: %v, want a refusal with the code %s", err, RouteNotStored)
	}
	if _, held, _ := apptest.DynamicRoutesOf(a.H.Gateway).Get("first"); !held || !served("first.example") {
		t.Fatalf("the route whose removal was refused is held: %v, served: %v; want both", held, served("first.example"))
	}
	if list, err := apptest.DynamicRoutesOf(b.H.Gateway).List(); err != nil || len(list) != 1 {
		got := len(list)
		t.Fatalf("web-2 holds %d routes after two refused calls on web-1, want 1", got)
	}
}

// The routes are put behind the Caddyfile that runs. schild writes the file of
// the operator at no time, and what runs does not grow with every load.
func TestRoutesAreSetBehindTheCaddyfileInForce(t *testing.T) {
	b := reload_bench.StartReloadBench(t, reload_bench.GroupCaddyfile)
	ctx := context.Background()
	b.Load(reload_bench.GroupCaddyfile + reload_bench.SentSite)
	written, err := os.ReadFile(b.CaddyfilePath())
	if err != nil {
		t.Fatal(err)
	}
	file := string(written)
	if !b.Served("sent.example") {
		t.Fatal("the new website is not served")
	}
	for _, id := range []string{"extra", "more"} {
		if err := apptest.DynamicRoutesOf(b.Gateway).Put(ctx, reload_bench.BenchRoute(b, id)); err != nil {
			t.Fatal(err)
		}
	}
	if !b.Served("sent.example") || !b.Served("extra.example") || !b.Served("more.example") {
		t.Fatalf("after two routes were set: the website of the Caddyfile served: %v, the routes: %v %v; want all", b.Served("sent.example"), b.Served("extra.example"), b.Served("more.example"))
	}
	unchanged := func(when string, routes int) {
		t.Helper()
		_, text, additional := b.Gateway.IngressInForce()
		if string(text) != file || strings.Count(additional, "# schild-route: ") != routes {
			t.Fatalf("%s: runs\n%s\nand behind it\n%s", when, text, additional)
		}
		if got, err := os.ReadFile(filepath.Join(b.Dir, "Caddyfile")); err != nil || string(got) != file {
			t.Fatalf("%s: the file of the operator is another one (%v):\n%s", when, err, got)
		}
		if _, err := os.Stat(apptest.SentCaddyfilePath(b.Data())); !os.IsNotExist(err) {
			t.Fatalf("%s: schild keeps a Caddyfile of its own: %v", when, err)
		}
	}
	unchanged("with two routes", 2)
	for _, id := range []string{"extra", "more"} {
		if err := apptest.DynamicRoutesOf(b.Gateway).Delete(ctx, id); err != nil {
			t.Fatal(err)
		}
	}
	if !b.Served("sent.example") || b.Served("extra.example") {
		t.Fatalf("after the routes were removed: the website of the Caddyfile served: %v, the route: %v", b.Served("sent.example"), b.Served("extra.example"))
	}
	unchanged("without routes", 0)
}

// Another Caddyfile is loaded while the gateway holds routes. The reload brings
// the routes along: no look has to load them again.
func TestRoutesRunWithAnotherCaddyfile(t *testing.T) {
	b := reload_bench.StartReloadBench(t, reload_bench.GroupCaddyfile)
	if err := apptest.DynamicRoutesOf(b.Gateway).Put(context.Background(), reload_bench.BenchRoute(b, "extra")); err != nil || !b.Served("extra.example") {
		t.Fatalf("a route: %v, served: %v", err, b.Served("extra.example"))
	}
	b.Load(reload_bench.GroupCaddyfile + reload_bench.SentSite)
	if !b.Served("extra.example") || !b.Served("sent.example") {
		t.Fatalf("after the reload: the route served: %v, the new website: %v; want both", b.Served("extra.example"), b.Served("sent.example"))
	}
	b.Load(reload_bench.GroupCaddyfile)
	if !b.Served("extra.example") || b.Served("sent.example") || !b.Served("shop.example") {
		t.Fatalf("after the way back: the route served: %v, the website that is gone: %v, the website of the file: %v", b.Served("extra.example"), b.Served("sent.example"), b.Served("shop.example"))
	}
}

// A start serves the routes of schild.db from its first config on. The
// upstream of the routes answers nothing: Caddy answers 502 for a route it
// runs, and 200 without a body for a host it has no site for.
func TestStartServesTheRoutes(t *testing.T) {
	dir := apptest.ShortDir(t)
	kept, extra := reload_bench.TestRoute("kept", "http://127.0.0.1:1"), reload_bench.TestRoute("extra", "http://127.0.0.1:1")
	writeRoutes(t, dir, kept, extra)
	b := &reload_bench.ReloadBench{Harness: apptest.New(t, apptest.Options{Dir: dir, Listeners: true, Caddyfile: reload_bench.GroupCaddyfile}), T: t}
	for _, id := range []string{"kept", "extra"} {
		if code, _ := b.Body(id + ".example"); code != 502 {
			t.Errorf("route %s after the start: %d, want the 502 of its upstream", id, code)
		}
	}
	if !b.Served("shop.example") {
		t.Error("the website of the Caddyfile is not served")
	}
}

// writeRoutes puts all in the place of the stored routes of the gateway below dir. No group
// has to take them over.
func writeRoutes(t *testing.T, dir string, all ...routes.Route) {
	t.Helper()
	var rows []store.DynamicRoute
	for _, r := range all {
		raw, err := json.Marshal(r)
		if err != nil {
			t.Fatal(err)
		}
		rows = append(rows, store.DynamicRoute{ID: r.ID, Route: raw})
	}
	database := databaseOf(t, filepath.Join(dir, "data"))
	defer database.Close()
	if err := database.ReplaceDynamicRoutes(context.Background(), rows); err != nil {
		t.Fatal(err)
	}
}

// The operator changes the Caddyfile and does not reload yet. A route set in
// between goes behind the Caddyfile that runs, and does not put the change in
// force.
func TestARouteDoesNotLoadAChangedCaddyfile(t *testing.T) {
	b := reload_bench.StartReloadBench(t, reload_bench.GroupCaddyfile)
	b.Write(reload_bench.GroupCaddyfile + reload_bench.SentSite)
	if err := apptest.DynamicRoutesOf(b.Gateway).Put(context.Background(), reload_bench.BenchRoute(b, "extra")); err != nil {
		t.Fatal(err)
	}
	if b.Served("sent.example") || !b.Served("extra.example") || !b.Served("shop.example") {
		t.Fatalf("after a route was set: the website nobody loaded served: %v, the route: %v, the website that runs: %v", b.Served("sent.example"), b.Served("extra.example"), b.Served("shop.example"))
	}
}

// The Caddyfile holds a comment that starts like the block of a route, and a
// website behind it. They are the operator's: a route set after that goes
// behind them.
func TestTextThatLooksLikeARouteStaysInTheCaddyfile(t *testing.T) {
	b := reload_bench.StartReloadBench(t, reload_bench.GroupCaddyfile)
	ctx := context.Background()
	b.Load(reload_bench.GroupCaddyfile + "\n# schild-route: mine\n" + strings.TrimPrefix(reload_bench.SentSite, "\n"))
	for _, id := range []string{"extra", "more"} {
		if err := apptest.DynamicRoutesOf(b.Gateway).Put(ctx, reload_bench.BenchRoute(b, id)); err != nil {
			t.Fatal(err)
		}
		if !b.Served("sent.example") || !b.Served(id+".example") {
			t.Fatalf("after route %s was set: the website of the Caddyfile served: %v, the route: %v; want both", id, b.Served("sent.example"), b.Served(id+".example"))
		}
	}
	for _, id := range []string{"extra", "more"} {
		if err := apptest.DynamicRoutesOf(b.Gateway).Delete(ctx, id); err != nil {
			t.Fatal(err)
		}
	}
	if !b.Served("sent.example") || b.Served("extra.example") {
		t.Fatalf("after the routes were removed: the website of the Caddyfile served: %v, the route: %v", b.Served("sent.example"), b.Served("extra.example"))
	}
}

// While a call sets a route, another Caddyfile is loaded: after the call
// decided which routes to load and before it loads them. The call puts its
// routes behind the Caddyfile that was just loaded.
func TestRouteLoadKeepsACaddyfileLoadedMeanwhile(t *testing.T) {
	b := reload_bench.StartReloadBench(t, reload_bench.GroupCaddyfile)
	ctx := context.Background()
	if err := apptest.DynamicRoutesOf(b.Gateway).Put(ctx, reload_bench.BenchRoute(b, "first")); err != nil {
		t.Fatal(err)
	}
	var once sync.Once
	restore := BeforeRouteSwap(b.Data(), func() { once.Do(func() { b.Load(reload_bench.GroupCaddyfile + reload_bench.SentSite) }) })
	defer restore()
	err := apptest.DynamicRoutesOf(b.Gateway).Put(ctx, reload_bench.BenchRoute(b, "extra"))
	restore()
	if err != nil {
		t.Fatalf("the route: %v", err)
	}
	all := func(what string) {
		t.Helper()
		for _, host := range []string{"sent.example", "first.example", "extra.example", "shop.example"} {
			if !b.Served(host) {
				t.Fatalf("%s: %s is not served", what, host)
			}
		}
	}
	all("after the call")
	apptest.DynamicRoutesOf(b.Gateway).Look()
	all("after the next look")
}

// An older version kept a Caddyfile with the routes in the data directory. When
// the rest of it is the Caddyfile of the operator, the start removes it, whether its blocks
// have the header line or are of a build before it. The routes run, once.
func TestStartRemovesAKeptCaddyfileThatHoldsNothingElse(t *testing.T) {
	kept := reload_bench.TestRoute("kept", "http://127.0.0.1:1")
	rendered := routes.RenderCaddyfile([]routes.Route{kept})
	for name, sent := range map[string]string{
		"with the header line":       reload_bench.GroupCaddyfile + "\n" + RoutesHeader(rendered) + rendered,
		"of a build before the line": reload_bench.GroupCaddyfile + "\n" + rendered,
		"without routes":             reload_bench.GroupCaddyfile,
	} {
		t.Run(name, func(t *testing.T) {
			dir := apptest.ShortDir(t)
			writeRoutes(t, dir, kept)
			b := &reload_bench.ReloadBench{Harness: apptest.New(t, apptest.Options{Dir: dir, Listeners: true, Caddyfile: reload_bench.GroupCaddyfile, SentCaddyfile: sent}), T: t}
			if _, err := os.Stat(apptest.SentCaddyfilePath(b.Data())); !os.IsNotExist(err) {
				t.Errorf("the kept Caddyfile is still there: %v", err)
			}
			if err := apptest.DynamicRoutesOf(b.Gateway).Put(context.Background(), reload_bench.TestRoute("extra", "http://127.0.0.1:1")); err != nil {
				t.Fatal(err)
			}
			for _, id := range []string{"kept", "extra"} {
				if code, _ := b.Body(id + ".example"); code != 502 {
					t.Errorf("route %s: %d, want the 502 of its upstream", id, code)
				}
			}
			if !b.Served("shop.example") {
				t.Error("the website of the Caddyfile is not served")
			}
		})
	}
}

// The kept Caddyfile holds another website than the Caddyfile of the operator: the start
// is refused, names both files and changes neither.
func TestStartRefusesAnotherKeptCaddyfile(t *testing.T) {
	dir := apptest.ShortDir(t)
	h := apptest.New(t, apptest.Options{Dir: dir, Listeners: true, StartFails: true, Caddyfile: reload_bench.GroupCaddyfile, SentCaddyfile: reload_bench.GroupCaddyfile + reload_bench.SentSite})
	sent, file := apptest.SentCaddyfilePath(filepath.Join(dir, "data")), filepath.Join(dir, "Caddyfile")
	err := h.Stop()
	if err == nil || !strings.Contains(err.Error(), sent) || !strings.Contains(err.Error(), file) {
		t.Fatalf("got %v, want a refusal that names %s and %s", err, sent, file)
	}
	if text, err := os.ReadFile(sent); err != nil || !strings.Contains(string(text), "sent.example") {
		t.Fatalf("the kept Caddyfile after the refusal: %v %q", err, text)
	}
}

// With the kept Caddyfile go the files an unfinished load left next to it, and
// nothing else.
func TestKeptCaddyfileLeavesOtherFiles(t *testing.T) {
	b := reload_bench.StartReloadBench(t, reload_bench.GroupCaddyfile)
	data := t.TempDir()
	sent := apptest.SentCaddyfilePath(data)
	dir := filepath.Dir(sent)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	same, err := os.ReadFile(b.CaddyfilePath())
	if err != nil {
		t.Fatal(err)
	}
	for f, text := range map[string][]byte{sent: same, filepath.Join(dir, ".sent-123"): []byte("x"), filepath.Join(dir, "other"): []byte("x")} {
		if err := os.WriteFile(f, text, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for range 2 { // the second time there is nothing to do
		if err := caddy_config.DropSentCaddyfile(b.CaddyfilePath(), data, slog.Default()); err != nil {
			t.Fatal(err)
		}
	}
	for f, want := range map[string]bool{sent: false, filepath.Join(dir, ".sent-123"): false, filepath.Join(dir, "other"): true} {
		if _, err := os.Stat(f); (err == nil) != want {
			t.Fatalf("%s: there %v, want %v", f, err == nil, want)
		}
	}
}

// schild.db cannot be read. A start serves the Caddyfile without the routes.
// A reload would take them away, so it is refused.
func TestReloadWithUnreadableRoutesIsRefused(t *testing.T) {
	b := reload_bench.StartReloadBench(t, reload_bench.GroupCaddyfile)
	if err := apptest.DynamicRoutesOf(b.Gateway).Put(context.Background(), reload_bench.BenchRoute(b, "extra")); err != nil {
		t.Fatal(err)
	}
	storeUnreadableRoute(t, b.Data())
	b.Write(reload_bench.GroupCaddyfile + reload_bench.SentSite)
	if _, err := b.Reload(); err == nil || !strings.Contains(err.Error(), "the routes cannot be read") {
		t.Fatalf("got %v", err)
	}
	if !b.Served("extra.example") || b.Served("sent.example") {
		t.Fatalf("after the refusal: the route served: %v, the new website: %v", b.Served("extra.example"), b.Served("sent.example"))
	}
	if err := b.Stop(); err != nil {
		t.Fatal(err)
	}
	again := &reload_bench.ReloadBench{Harness: apptest.New(t, apptest.Options{Dir: b.Dir, Listeners: true, Caddyfile: reload_bench.GroupCaddyfile}), T: t}
	if !again.Served("shop.example") {
		t.Fatal("a start with unreadable routes does not serve the Caddyfile")
	}
}

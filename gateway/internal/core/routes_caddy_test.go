//go:build !release

package core_test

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
	"github.com/deutschland-schild/schild/gateway/internal/core"
	"github.com/deutschland-schild/schild/gateway/internal/feature/storage/store"
)

// The declarative routes with a Caddy that runs: what a load that half
// failed leaves, and which Caddyfile the routes are put behind. A process
// runs one Caddy, so these tests are not parallel and one gateway loads.

// benchRoute is a route to the backend of the bench, on its HTTP port.
func benchRoute(b *reloadBench, id string) routes.Route {
	return testRoute(id, b.Backend.URL)
}

// served reports whether a request for host reaches the backend.
func (b *reloadBench) served(host string) bool {
	b.t.Helper()
	_, body := b.body(host)
	return body == "app ok"
}

// fill puts the port and the backend of the bench into a Caddyfile.
func (b *reloadBench) fill(caddyfile string) []byte {
	return []byte(strings.NewReplacer("{backend}", strings.TrimPrefix(b.Backend.URL, "http://"), "{port}", strings.TrimPrefix(b.IngressAddr, "127.0.0.1:")).Replace(caddyfile))
}

// load is a change of the Caddyfile and `schild reload`.
func (b *reloadBench) load(caddyfile string) {
	b.t.Helper()
	b.write(caddyfile)
	if _, err := b.Reload(); err != nil {
		b.t.Fatal(err)
	}
}

const sentSite = "\nhttp://sent.example:{port} {\n\tschild\n\treverse_proxy {backend}\n}\n"

// A single gateway cannot write schild.db: the call is refused, and the
// route it loaded for the call does not run. A removal likewise: the route
// goes on.
func TestRouteCallThatIsNotStoredRunsNothing(t *testing.T) {
	b := startReloadBench(t, groupCaddyfile)
	ctx := context.Background()
	if err := b.Gateway.PutRoute(ctx, benchRoute(b, "first")); err != nil {
		t.Fatal(err)
	}
	unblock := blockStoredRoutes(t, b.data())
	if err := b.Gateway.PutRoute(ctx, benchRoute(b, "extra")); core.RouteCode(err) != core.RouteNotStored {
		t.Fatalf("a route whose file is not written: %v, want a refusal with the code %s", err, core.RouteNotStored)
	}
	if _, held, _ := b.Gateway.GetRoute("extra"); held || b.served("extra.example") {
		t.Fatalf("the refused route is held: %v, served: %v; want neither", held, b.served("extra.example"))
	}
	if err := b.Gateway.DeleteRoute(ctx, "first"); core.RouteCode(err) != core.RouteNotStored {
		t.Fatalf("a removal whose file is not written: %v, want a refusal with the code %s", err, core.RouteNotStored)
	}
	if _, held, _ := b.Gateway.GetRoute("first"); !held || !b.served("first.example") {
		t.Fatalf("the route whose removal was refused is held: %v, served: %v; want both", held, b.served("first.example"))
	}
	unblock()
	if err := b.Gateway.DeleteRoute(ctx, "first"); err != nil || b.served("first.example") {
		t.Fatalf("the removal once the file can be written: %v, still served: %v", err, b.served("first.example"))
	}
}

// A gateway of a group cannot write the record of a route: the call is
// refused, the route it loaded for the call does not run, and the other
// gateway never hears of it.
func TestRouteCallWithoutARecordRunsNothing(t *testing.T) {
	nodes := newGroup(t, "web-1", "web-2")
	a, b := nodes[0], nodes[1]
	loads := core.FakeRouteLoads(filepath.Join(a.dir, "data"))
	loads.RealLoads()
	noDrain := strings.TrimSuffix(a.clusterJSON(), "}") + `, "drain": {"delay_s": 0, "grace_s": 1}}`
	a.h = apptest.New(t, apptest.Options{Dir: a.dir, Listeners: true, Caddyfile: groupCaddyfile, ModuleSettings: inGroup(noDrain)})
	a.h.WaitFor("the mesh of web-1 listens", func() bool { return nodeOf(a.h).Addr() != "" })
	b.startIngress(t)
	inService(t, nodes...)
	a.h.WaitFor("the ingress of web-1 runs", func() bool {
		_, err := a.h.Reload()
		return err == nil
	})
	ctx := context.Background()
	served := func(host string) bool {
		t.Helper()
		_, body := getHost(t, "http://"+a.h.IngressAddr+"/", host)
		return body == "app ok"
	}
	if err := a.h.Gateway.PutRoute(ctx, testRoute("first", a.h.Backend.URL)); err != nil || !served("first.example") {
		t.Fatalf("a route: %v, served: %v", err, served("first.example"))
	}
	b.h.WaitFor("web-2 holds the route", func() bool { _, ok, _ := b.h.Gateway.GetRoute("first"); return ok })

	loads.FailPublish(2)
	if err := a.h.Gateway.PutRoute(ctx, testRoute("extra", a.h.Backend.URL)); core.RouteCode(err) != core.RouteNotStored {
		t.Fatalf("a route whose record is not written: %v, want a refusal with the code %s", err, core.RouteNotStored)
	}
	if _, held, _ := a.h.Gateway.GetRoute("extra"); held || served("extra.example") {
		t.Fatalf("the refused route is held: %v, served: %v; want neither", held, served("extra.example"))
	}
	if err := a.h.Gateway.DeleteRoute(ctx, "first"); core.RouteCode(err) != core.RouteNotStored {
		t.Fatalf("a removal whose record is not written: %v, want a refusal with the code %s", err, core.RouteNotStored)
	}
	if _, held, _ := a.h.Gateway.GetRoute("first"); !held || !served("first.example") {
		t.Fatalf("the route whose removal was refused is held: %v, served: %v; want both", held, served("first.example"))
	}
	if list, err := b.h.Gateway.ListRoutes(); err != nil || len(list) != 1 {
		got := len(list)
		t.Fatalf("web-2 holds %d routes after two refused calls on web-1, want 1", got)
	}
}

// The routes are put behind the Caddyfile that runs. schild writes the file of
// the operator at no time, and what runs does not grow with every load.
func TestRoutesAreSetBehindTheCaddyfileInForce(t *testing.T) {
	b := startReloadBench(t, groupCaddyfile)
	ctx := context.Background()
	file := string(b.fill(groupCaddyfile + sentSite))
	b.load(groupCaddyfile + sentSite)
	if !b.served("sent.example") {
		t.Fatal("the new website is not served")
	}
	for _, id := range []string{"extra", "more"} {
		if err := b.Gateway.PutRoute(ctx, benchRoute(b, id)); err != nil {
			t.Fatal(err)
		}
	}
	if !b.served("sent.example") || !b.served("extra.example") || !b.served("more.example") {
		t.Fatalf("after two routes were set: the website of the Caddyfile served: %v, the routes: %v %v; want all", b.served("sent.example"), b.served("extra.example"), b.served("more.example"))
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
		if _, err := os.Stat(core.SentCaddyfilePath(b.data())); !os.IsNotExist(err) {
			t.Fatalf("%s: schild keeps a Caddyfile of its own: %v", when, err)
		}
	}
	unchanged("with two routes", 2)
	for _, id := range []string{"extra", "more"} {
		if err := b.Gateway.DeleteRoute(ctx, id); err != nil {
			t.Fatal(err)
		}
	}
	if !b.served("sent.example") || b.served("extra.example") {
		t.Fatalf("after the routes were removed: the website of the Caddyfile served: %v, the route: %v", b.served("sent.example"), b.served("extra.example"))
	}
	unchanged("without routes", 0)
}

// Another Caddyfile is loaded while the gateway holds routes. The reload brings
// the routes along: no look has to load them again.
func TestRoutesRunWithAnotherCaddyfile(t *testing.T) {
	b := startReloadBench(t, groupCaddyfile)
	if err := b.Gateway.PutRoute(context.Background(), benchRoute(b, "extra")); err != nil || !b.served("extra.example") {
		t.Fatalf("a route: %v, served: %v", err, b.served("extra.example"))
	}
	b.load(groupCaddyfile + sentSite)
	if !b.served("extra.example") || !b.served("sent.example") {
		t.Fatalf("after the reload: the route served: %v, the new website: %v; want both", b.served("extra.example"), b.served("sent.example"))
	}
	b.load(groupCaddyfile)
	if !b.served("extra.example") || b.served("sent.example") || !b.served("shop.example") {
		t.Fatalf("after the way back: the route served: %v, the website that is gone: %v, the website of the file: %v", b.served("extra.example"), b.served("sent.example"), b.served("shop.example"))
	}
}

// A start serves the routes of schild.db from its first config on. The
// upstream of the routes answers nothing: Caddy answers 502 for a route it
// runs, and 200 without a body for a host it has no site for.
func TestStartServesTheRoutes(t *testing.T) {
	dir := apptest.ShortDir(t)
	kept, extra := testRoute("kept", "http://127.0.0.1:1"), testRoute("extra", "http://127.0.0.1:1")
	writeRoutes(t, dir, kept, extra)
	b := &reloadBench{Harness: apptest.New(t, apptest.Options{Dir: dir, Listeners: true, Caddyfile: groupCaddyfile}), t: t}
	for _, id := range []string{"kept", "extra"} {
		if code, _ := b.body(id + ".example"); code != 502 {
			t.Errorf("route %s after the start: %d, want the 502 of its upstream", id, code)
		}
	}
	if !b.served("shop.example") {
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
	b := startReloadBench(t, groupCaddyfile)
	b.write(groupCaddyfile + sentSite)
	if err := b.Gateway.PutRoute(context.Background(), benchRoute(b, "extra")); err != nil {
		t.Fatal(err)
	}
	if b.served("sent.example") || !b.served("extra.example") || !b.served("shop.example") {
		t.Fatalf("after a route was set: the website nobody loaded served: %v, the route: %v, the website that runs: %v", b.served("sent.example"), b.served("extra.example"), b.served("shop.example"))
	}
}

// The Caddyfile holds a comment that starts like the block of a route, and a
// website behind it. They are the operator's: a route set after that goes
// behind them.
func TestTextThatLooksLikeARouteStaysInTheCaddyfile(t *testing.T) {
	b := startReloadBench(t, groupCaddyfile)
	ctx := context.Background()
	b.load(groupCaddyfile + "\n# schild-route: mine\n" + strings.TrimPrefix(sentSite, "\n"))
	for _, id := range []string{"extra", "more"} {
		if err := b.Gateway.PutRoute(ctx, benchRoute(b, id)); err != nil {
			t.Fatal(err)
		}
		if !b.served("sent.example") || !b.served(id+".example") {
			t.Fatalf("after route %s was set: the website of the Caddyfile served: %v, the route: %v; want both", id, b.served("sent.example"), b.served(id+".example"))
		}
	}
	for _, id := range []string{"extra", "more"} {
		if err := b.Gateway.DeleteRoute(ctx, id); err != nil {
			t.Fatal(err)
		}
	}
	if !b.served("sent.example") || b.served("extra.example") {
		t.Fatalf("after the routes were removed: the website of the Caddyfile served: %v, the route: %v", b.served("sent.example"), b.served("extra.example"))
	}
}

// While a call sets a route, another Caddyfile is loaded: after the call
// decided which routes to load and before it loads them. The call puts its
// routes behind the Caddyfile that was just loaded.
func TestRouteLoadKeepsACaddyfileLoadedMeanwhile(t *testing.T) {
	b := startReloadBench(t, groupCaddyfile)
	ctx := context.Background()
	if err := b.Gateway.PutRoute(ctx, benchRoute(b, "first")); err != nil {
		t.Fatal(err)
	}
	var once sync.Once
	restore := core.BeforeRouteSwap(b.data(), func() { once.Do(func() { b.load(groupCaddyfile + sentSite) }) })
	defer restore()
	err := b.Gateway.PutRoute(ctx, benchRoute(b, "extra"))
	restore()
	if err != nil {
		t.Fatalf("the route: %v", err)
	}
	all := func(what string) {
		t.Helper()
		for _, host := range []string{"sent.example", "first.example", "extra.example", "shop.example"} {
			if !b.served(host) {
				t.Fatalf("%s: %s is not served", what, host)
			}
		}
	}
	all("after the call")
	b.Gateway.SyncRoutes()
	all("after the next look")
}

// An older version kept a Caddyfile with the routes in the data directory. When
// the rest of it is ingress.caddyfile, the start removes it, whether its blocks
// have the header line or are of a build before it. The routes run, once.
func TestStartRemovesAKeptCaddyfileThatHoldsNothingElse(t *testing.T) {
	kept := testRoute("kept", "http://127.0.0.1:1")
	rendered := routes.RenderCaddyfile([]routes.Route{kept})
	for name, sent := range map[string]string{
		"with the header line":       groupCaddyfile + "\n" + core.RoutesHeader(rendered) + rendered,
		"of a build before the line": groupCaddyfile + "\n" + rendered,
		"without routes":             groupCaddyfile,
	} {
		t.Run(name, func(t *testing.T) {
			dir := apptest.ShortDir(t)
			writeRoutes(t, dir, kept)
			b := &reloadBench{Harness: apptest.New(t, apptest.Options{Dir: dir, Listeners: true, Caddyfile: groupCaddyfile, SentCaddyfile: sent}), t: t}
			if _, err := os.Stat(core.SentCaddyfilePath(b.data())); !os.IsNotExist(err) {
				t.Errorf("the kept Caddyfile is still there: %v", err)
			}
			if err := b.Gateway.PutRoute(context.Background(), testRoute("extra", "http://127.0.0.1:1")); err != nil {
				t.Fatal(err)
			}
			for _, id := range []string{"kept", "extra"} {
				if code, _ := b.body(id + ".example"); code != 502 {
					t.Errorf("route %s: %d, want the 502 of its upstream", id, code)
				}
			}
			if !b.served("shop.example") {
				t.Error("the website of the Caddyfile is not served")
			}
		})
	}
}

// The kept Caddyfile holds another website than ingress.caddyfile: the start
// is refused, names both files and changes neither.
func TestStartRefusesAnotherKeptCaddyfile(t *testing.T) {
	dir := apptest.ShortDir(t)
	h := apptest.New(t, apptest.Options{Dir: dir, Listeners: true, StartFails: true, Caddyfile: groupCaddyfile, SentCaddyfile: groupCaddyfile + sentSite})
	sent, file := core.SentCaddyfilePath(filepath.Join(dir, "data")), filepath.Join(dir, "Caddyfile")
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
	b := startReloadBench(t, groupCaddyfile)
	data := t.TempDir()
	sent := core.SentCaddyfilePath(data)
	dir := filepath.Dir(sent)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	for f, text := range map[string][]byte{sent: b.fill(groupCaddyfile), filepath.Join(dir, ".sent-123"): []byte("x"), filepath.Join(dir, "other"): []byte("x")} {
		if err := os.WriteFile(f, text, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for range 2 { // the second time there is nothing to do
		if err := core.DropSentCaddyfile(b.Gateway.Config(), data, slog.Default()); err != nil {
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
	b := startReloadBench(t, groupCaddyfile)
	if err := b.Gateway.PutRoute(context.Background(), benchRoute(b, "extra")); err != nil {
		t.Fatal(err)
	}
	storeUnreadableRoute(t, b.data())
	b.write(groupCaddyfile + sentSite)
	if _, err := b.Reload(); err == nil || !strings.Contains(err.Error(), "the routes cannot be read") {
		t.Fatalf("got %v", err)
	}
	if !b.served("extra.example") || b.served("sent.example") {
		t.Fatalf("after the refusal: the route served: %v, the new website: %v", b.served("extra.example"), b.served("sent.example"))
	}
	if err := b.Stop(); err != nil {
		t.Fatal(err)
	}
	again := &reloadBench{Harness: apptest.New(t, apptest.Options{Dir: b.Dir, Listeners: true, Caddyfile: groupCaddyfile}), t: t}
	if !again.served("shop.example") {
		t.Fatal("a start with unreadable routes does not serve the Caddyfile")
	}
}

//go:build !release

package app_test

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/deutschland-schild/schild/contract/routes"
	"github.com/deutschland-schild/schild/gateway/internal/app"
	"github.com/deutschland-schild/schild/gateway/internal/apptest"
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

const sentSite = "\nhttp://sent.example:{port} {\n\tschild\n\treverse_proxy {backend}\n}\n"

// Caddy takes the routes, and the data directory cannot hold the Caddyfile
// with them. The routes run, so the call says that they hold, lists them and
// stores them. (Before, the call answered an error, the route was not
// listed, and requests for it reached its upstream: review finding 8.)
func TestRouteLoadThatIsNotStoredIsALoad(t *testing.T) {
	b := startReloadBench(t, groupCaddyfile)
	ctx := context.Background()
	restore := app.FailSentStore(b.data())
	defer restore()
	if _, err := b.App.PutRoute(ctx, benchRoute(b, "extra")); err != nil {
		t.Fatalf("a route whose Caddyfile is not stored: %v", err)
	}
	if _, held := b.App.GetRoute("extra"); !held || !b.served("extra.example") {
		t.Fatalf("the route is held: %v, served: %v; want both", held, b.served("extra.example"))
	}
	if b.sent() != "" {
		t.Fatal("the Caddyfile was stored: the test did not make the store fail")
	}
	if _, err := b.App.DeleteRoute(ctx, "extra"); err != nil {
		t.Fatalf("the removal of a route whose Caddyfile is not stored: %v", err)
	}
	if _, held := b.App.GetRoute("extra"); held || b.served("extra.example") {
		t.Fatalf("the removed route is held: %v, served: %v; want neither", held, b.served("extra.example"))
	}
	if !b.served("shop.example") {
		t.Fatal("the website of the Caddyfile is gone")
	}
}

// A single gateway cannot write routes.json: the call is refused, and the
// route it loaded for the call does not run. A removal likewise: the route
// goes on.
func TestRouteCallThatIsNotStoredRunsNothing(t *testing.T) {
	b := startReloadBench(t, groupCaddyfile)
	ctx := context.Background()
	if _, err := b.App.PutRoute(ctx, benchRoute(b, "first")); err != nil {
		t.Fatal(err)
	}
	unblock := blockRoutesFile(t, b.data())
	if _, err := b.App.PutRoute(ctx, benchRoute(b, "extra")); app.RouteCode(err) != app.RouteNotStored {
		t.Fatalf("a route whose file is not written: %v, want a refusal with the code %s", err, app.RouteNotStored)
	}
	if _, held := b.App.GetRoute("extra"); held || b.served("extra.example") {
		t.Fatalf("the refused route is held: %v, served: %v; want neither", held, b.served("extra.example"))
	}
	if _, err := b.App.DeleteRoute(ctx, "first"); app.RouteCode(err) != app.RouteNotStored {
		t.Fatalf("a removal whose file is not written: %v, want a refusal with the code %s", err, app.RouteNotStored)
	}
	if _, held := b.App.GetRoute("first"); !held || !b.served("first.example") {
		t.Fatalf("the route whose removal was refused is held: %v, served: %v; want both", held, b.served("first.example"))
	}
	unblock()
	if _, err := b.App.DeleteRoute(ctx, "first"); err != nil || b.served("first.example") {
		t.Fatalf("the removal once the file can be written: %v, still served: %v", err, b.served("first.example"))
	}
}

// A gateway of a group cannot write the record of a route: the call is
// refused, the route it loaded for the call does not run, and the other
// gateway never hears of it.
func TestRouteCallWithoutARecordRunsNothing(t *testing.T) {
	nodes := newGroup(t, "web-1", "web-2")
	a, b := nodes[0], nodes[1]
	loads := app.FakeRouteLoads(filepath.Join(a.dir, "data"))
	loads.RealLoads()
	noDrain := strings.Replace(a.clusterYAML(), "}\n", ", drain: {delay_s: 0, grace_s: 1}}\n", 1)
	a.h = apptest.New(t, apptest.Options{Dir: a.dir, Listeners: true, Caddyfile: groupCaddyfile, Extra: noDrain})
	a.h.WaitFor("the mesh of web-1 listens", func() bool { return a.h.App.Cluster.Addr() != "" })
	b.startIngress(t)
	inService(t, nodes...)
	a.h.WaitFor("the ingress of web-1 runs", func() bool {
		_, err := a.h.App.ReloadIngress(false)
		return err == nil
	})
	ctx := context.Background()
	served := func(host string) bool {
		t.Helper()
		_, body := getHost(t, "http://"+a.h.IngressAddr+"/", host)
		return body == "app ok"
	}
	if _, err := a.h.App.PutRoute(ctx, testRoute("first", a.h.Backend.URL)); err != nil || !served("first.example") {
		t.Fatalf("a route: %v, served: %v", err, served("first.example"))
	}
	b.h.WaitFor("web-2 holds the route", func() bool { _, ok := b.h.App.GetRoute("first"); return ok })

	loads.FailPublish(2)
	if _, err := a.h.App.PutRoute(ctx, testRoute("extra", a.h.Backend.URL)); app.RouteCode(err) != app.RouteNotStored {
		t.Fatalf("a route whose record is not written: %v, want a refusal with the code %s", err, app.RouteNotStored)
	}
	if _, held := a.h.App.GetRoute("extra"); held || served("extra.example") {
		t.Fatalf("the refused route is held: %v, served: %v; want neither", held, served("extra.example"))
	}
	if _, err := a.h.App.DeleteRoute(ctx, "first"); app.RouteCode(err) != app.RouteNotStored {
		t.Fatalf("a removal whose record is not written: %v, want a refusal with the code %s", err, app.RouteNotStored)
	}
	if _, held := a.h.App.GetRoute("first"); !held || !served("first.example") {
		t.Fatalf("the route whose removal was refused is held: %v, served: %v; want both", held, served("first.example"))
	}
	if got := len(b.h.App.ListRoutes()); got != 1 {
		t.Fatalf("web-2 holds %d routes after two refused calls on web-1, want 1", got)
	}
}

// The routes are put behind the Caddyfile in force. A Caddyfile sent with
// `schild ingress load` stays in force when a route is set or removed, and
// the text the gateway keeps does not grow with every load. (Before, a
// route was put behind ingress.caddyfile, and the websites of the sent
// Caddyfile were gone: review finding 19.)
func TestRoutesAreSetBehindTheCaddyfileInForce(t *testing.T) {
	b := startReloadBench(t, groupCaddyfile)
	ctx := context.Background()
	sent := b.fill(groupCaddyfile + sentSite)
	if _, err := b.App.LoadIngress(sent, false); err != nil || !b.served("sent.example") {
		t.Fatalf("the sent Caddyfile: %v, its website served: %v", err, b.served("sent.example"))
	}
	if _, err := b.App.PutRoute(ctx, benchRoute(b, "extra")); err != nil {
		t.Fatal(err)
	}
	if !b.served("sent.example") || !b.served("extra.example") {
		t.Fatalf("after a route was set: the website of the sent Caddyfile served: %v, the route: %v; want both", b.served("sent.example"), b.served("extra.example"))
	}
	if _, err := b.App.PutRoute(ctx, benchRoute(b, "more")); err != nil {
		t.Fatal(err)
	}
	base, generated := app.SplitRoutes([]byte(b.sent()))
	if string(base) != string(sent) || strings.Count(string(generated), "# schild-route: ") != 2 || strings.Count(b.sent(), app.RoutesHeader) != 1 {
		t.Fatalf("the Caddyfile the gateway keeps is not the sent one and two routes behind it:\n%s", b.sent())
	}
	for _, id := range []string{"extra", "more"} {
		if _, err := b.App.DeleteRoute(ctx, id); err != nil {
			t.Fatal(err)
		}
	}
	if !b.served("sent.example") || b.served("extra.example") {
		t.Fatalf("after the routes were removed: the website of the sent Caddyfile served: %v, the route: %v", b.served("sent.example"), b.served("extra.example"))
	}
	if b.sent() != string(sent) {
		t.Fatalf("after the routes were removed the gateway keeps another text than the sent one:\n%s", b.sent())
	}
}

// A Caddyfile is sent while the gateway holds routes. The sent text has no
// routes, so they stop running with its load; the look of the routes loads
// them behind it. `schild ingress reload -file` likewise.
func TestRoutesRunAgainAfterAnotherCaddyfileIsLoaded(t *testing.T) {
	b := startReloadBench(t, groupCaddyfile)
	ctx := context.Background()
	if _, err := b.App.PutRoute(ctx, benchRoute(b, "extra")); err != nil || !b.served("extra.example") {
		t.Fatalf("a route: %v, served: %v", err, b.served("extra.example"))
	}
	if _, err := b.App.LoadIngress(b.fill(groupCaddyfile+sentSite), false); err != nil {
		t.Fatal(err)
	}
	b.App.SyncRoutes()
	if !b.served("extra.example") || !b.served("sent.example") {
		t.Fatalf("after a Caddyfile was sent: the route served: %v, the website of the sent Caddyfile: %v; want both", b.served("extra.example"), b.served("sent.example"))
	}
	if _, err := b.App.ReloadIngressFile(false); err != nil {
		t.Fatal(err)
	}
	b.App.SyncRoutes()
	if !b.served("extra.example") || b.served("sent.example") || !b.served("shop.example") {
		t.Fatalf("after the reload of the file: the route served: %v, the website of the sent Caddyfile: %v, the website of the file: %v", b.served("extra.example"), b.served("sent.example"), b.served("shop.example"))
	}
}

// The Caddyfile a start reads holds other routes than the gateway: the
// last load was not stored, or a record came in right before the stop. The
// start looks and loads the routes the gateway holds. The routes of this
// test have an upstream that answers nothing: Caddy answers 502 for a route
// it runs, and 200 without a body for a host it has no site for.
func TestStartLoadsTheRoutesWhenTheCaddyfileHoldsOthers(t *testing.T) {
	dir := t.TempDir()
	kept, extra, gone := testRoute("kept", "http://127.0.0.1:1"), testRoute("extra", "http://127.0.0.1:1"), testRoute("gone", "http://127.0.0.1:1")
	if err := os.MkdirAll(filepath.Join(dir, "data"), 0o700); err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal([]routes.Route{kept, extra})
	if err := os.WriteFile(filepath.Join(dir, "data", "routes.json"), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	// The Caddyfile of the last load that was stored: with kept and gone,
	// without extra.
	sent := groupCaddyfile + "\n" + app.RoutesHeader + routes.RenderCaddyfile([]routes.Route{kept, gone})
	b := &reloadBench{Harness: apptest.New(t, apptest.Options{Dir: dir, Listeners: true, Caddyfile: groupCaddyfile, SentCaddyfile: sent}), t: t}
	b.WaitFor("the ingress of the start runs", func() bool {
		_, err := b.App.ReloadIngress(false)
		return err == nil
	})
	runs := func(host string) bool {
		code, _ := b.body(host)
		return code == 502
	}
	b.WaitFor("the start loaded the routes the gateway holds", func() bool {
		b.App.SyncRoutes()
		return runs("extra.example") && !runs("gone.example")
	})
	if !runs("kept.example") || !b.served("shop.example") {
		t.Fatalf("after the start: the route both held runs: %v, the website of the Caddyfile is served: %v", runs("kept.example"), b.served("shop.example"))
	}
}

// splitRoutes finds what schild wrote behind a Caddyfile, also in a text of
// the build before the header line, and gives the text before it back as
// it was.
func TestSplitRoutes(t *testing.T) {
	rendered := routes.RenderCaddyfile([]routes.Route{testRoute("shop", "http://127.0.0.1:9001")})
	for _, tc := range []struct{ name, text, base, generated string }{
		{"no routes", "a {\n}\n", "a {\n}\n", ""},
		{"routes behind the header", "a {\n}\n\n" + app.RoutesHeader + rendered, "a {\n}\n", rendered},
		{"routes of the build before", "a {\n}\n\n" + rendered, "a {\n}\n", rendered},
		{"nothing before the routes", app.RoutesHeader + rendered, "", rendered},
		{"a comment that only looks like the mark", "a {\n\t# not a # schild-route: x\n}\n", "a {\n\t# not a # schild-route: x\n}\n", ""},
	} {
		base, generated := app.SplitRoutes([]byte(tc.text))
		if string(base) != tc.base || string(generated) != tc.generated {
			t.Errorf("%s: before %q, routes %q; want %q and %q", tc.name, base, generated, tc.base, tc.generated)
		}
	}
}

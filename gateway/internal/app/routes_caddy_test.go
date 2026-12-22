//go:build !release

package app_test

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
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
	if _, held, _ := b.App.GetRoute("extra"); !held || !b.served("extra.example") {
		t.Fatalf("the route is held: %v, served: %v; want both", held, b.served("extra.example"))
	}
	if b.sent() != "" {
		t.Fatal("the Caddyfile was stored: the test did not make the store fail")
	}
	if _, err := b.App.DeleteRoute(ctx, "extra"); err != nil {
		t.Fatalf("the removal of a route whose Caddyfile is not stored: %v", err)
	}
	if _, held, _ := b.App.GetRoute("extra"); held || b.served("extra.example") {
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
	if _, held, _ := b.App.GetRoute("extra"); held || b.served("extra.example") {
		t.Fatalf("the refused route is held: %v, served: %v; want neither", held, b.served("extra.example"))
	}
	if _, err := b.App.DeleteRoute(ctx, "first"); app.RouteCode(err) != app.RouteNotStored {
		t.Fatalf("a removal whose file is not written: %v, want a refusal with the code %s", err, app.RouteNotStored)
	}
	if _, held, _ := b.App.GetRoute("first"); !held || !b.served("first.example") {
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
	b.h.WaitFor("web-2 holds the route", func() bool { _, ok, _ := b.h.App.GetRoute("first"); return ok })

	loads.FailPublish(2)
	if _, err := a.h.App.PutRoute(ctx, testRoute("extra", a.h.Backend.URL)); app.RouteCode(err) != app.RouteNotStored {
		t.Fatalf("a route whose record is not written: %v, want a refusal with the code %s", err, app.RouteNotStored)
	}
	if _, held, _ := a.h.App.GetRoute("extra"); held || served("extra.example") {
		t.Fatalf("the refused route is held: %v, served: %v; want neither", held, served("extra.example"))
	}
	if _, err := a.h.App.DeleteRoute(ctx, "first"); app.RouteCode(err) != app.RouteNotStored {
		t.Fatalf("a removal whose record is not written: %v, want a refusal with the code %s", err, app.RouteNotStored)
	}
	if _, held, _ := a.h.App.GetRoute("first"); !held || !served("first.example") {
		t.Fatalf("the route whose removal was refused is held: %v, served: %v; want both", held, served("first.example"))
	}
	if list, err := b.h.App.ListRoutes(); err != nil || len(list) != 1 {
		got := len(list)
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
	base, generated := app.SplitRoutes([]byte(b.sent()), "")
	if string(base) != string(sent) || strings.Count(string(generated), "# schild-route: ") != 2 || strings.Count(b.sent(), "# schild-routes: ") != 1 {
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
	dir := apptest.ShortDir(t)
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
	sent := string(app.ComposeRoutes([]byte(groupCaddyfile), routes.RenderCaddyfile([]routes.Route{kept, gone})))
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

// A Caddyfile is sent, Caddy takes it, and the data directory cannot hold
// it: the gateway runs a Caddyfile that a start would not read. A route set
// after that goes behind the Caddyfile that runs. (Before, the routes were
// put behind the Caddyfile of the data directory, the one before: the
// website of the sent Caddyfile stopped answering with the next route.
// Review round 2, finding G, first case.)
func TestRoutesAreSetBehindACaddyfileThatRunsAndIsNotStored(t *testing.T) {
	b := startReloadBench(t, groupCaddyfile)
	ctx := context.Background()
	restore := app.FailSentStore(b.data())
	_, err := b.App.LoadIngress(b.fill(groupCaddyfile+sentSite), false)
	restore()
	if app.IngressCode(err) != app.IngressNotStored {
		t.Fatalf("a sent Caddyfile the data directory cannot hold: %v, want the code %s", err, app.IngressNotStored)
	}
	if b.sent() != "" || !b.served("sent.example") {
		t.Fatalf("the sent Caddyfile is stored: %v, its website served: %v; want not stored and served", b.sent() != "", b.served("sent.example"))
	}
	if _, err := b.App.PutRoute(ctx, benchRoute(b, "extra")); err != nil {
		t.Fatal(err)
	}
	if !b.served("sent.example") || !b.served("extra.example") || !b.served("shop.example") {
		t.Fatalf("after a route was set: the website of the sent Caddyfile served: %v, the route: %v, the website of the file: %v; want all three",
			b.served("sent.example"), b.served("extra.example"), b.served("shop.example"))
	}
	if _, err := b.App.DeleteRoute(ctx, "extra"); err != nil {
		t.Fatal(err)
	}
	if !b.served("sent.example") || b.served("extra.example") {
		t.Fatalf("after the route was removed: the website of the sent Caddyfile served: %v, the route: %v", b.served("sent.example"), b.served("extra.example"))
	}
}

// A sent Caddyfile holds a comment that starts like the block of a route,
// and a website behind it. They are the operator's: a route set after that
// goes behind them. (Before, everything from that comment on was taken for
// routes schild wrote and replaced by the routes of the gateway: the
// website stopped answering. Review round 2, finding G, second case.)
func TestTextThatLooksLikeARouteStaysInTheCaddyfile(t *testing.T) {
	b := startReloadBench(t, groupCaddyfile)
	ctx := context.Background()
	sent := b.fill(groupCaddyfile + "\n# schild-route: mine\n" + strings.TrimPrefix(sentSite, "\n"))
	if _, err := b.App.LoadIngress(sent, false); err != nil || !b.served("sent.example") {
		t.Fatalf("the sent Caddyfile: %v, its website served: %v", err, b.served("sent.example"))
	}
	for _, id := range []string{"extra", "more"} {
		if _, err := b.App.PutRoute(ctx, benchRoute(b, id)); err != nil {
			t.Fatal(err)
		}
		if !b.served("sent.example") || !b.served(id+".example") {
			t.Fatalf("after route %s was set: the website of the sent Caddyfile served: %v, the route: %v; want both", id, b.served("sent.example"), b.served(id+".example"))
		}
	}
	if base, _ := app.SplitRoutes([]byte(b.sent()), ""); string(base) != string(sent) {
		t.Fatalf("the Caddyfile the gateway keeps is not the sent one before its routes:\n%s", b.sent())
	}
	for _, id := range []string{"extra", "more"} {
		if _, err := b.App.DeleteRoute(ctx, id); err != nil {
			t.Fatal(err)
		}
	}
	if !b.served("sent.example") || b.sent() != string(sent) {
		t.Fatalf("after the routes were removed: the website of the sent Caddyfile served: %v, the gateway keeps:\n%s", b.served("sent.example"), b.sent())
	}
}

// While a call sets a route, another Caddyfile is sent: after the call
// decided which routes to load and before it loads them. The call reads the
// Caddyfile that runs and puts the new one in force in one step, so it puts
// its routes behind the Caddyfile that was just sent. (Before, the call had
// read the Caddyfile earlier and put that one back in force. The website of
// the sent Caddyfile was gone, and nothing loaded it again: the note of the
// other load was dropped because a load of the routes ran. Review round 2,
// finding G, read part.)
func TestRouteLoadKeepsACaddyfileSentMeanwhile(t *testing.T) {
	b := startReloadBench(t, groupCaddyfile)
	ctx := context.Background()
	if _, err := b.App.PutRoute(ctx, benchRoute(b, "first")); err != nil {
		t.Fatal(err)
	}
	var once sync.Once
	var sendErr error
	restore := app.BeforeRouteSwap(b.data(), func() {
		once.Do(func() { _, sendErr = b.App.LoadIngress(b.fill(groupCaddyfile+sentSite), false) })
	})
	defer restore()
	_, err := b.App.PutRoute(ctx, benchRoute(b, "extra"))
	restore()
	if err != nil || sendErr != nil {
		t.Fatalf("the route: %v, the Caddyfile sent meanwhile: %v", err, sendErr)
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
	b.App.SyncRoutes()
	all("after the next look")
}

// A build before the header line put the blocks of its routes behind the
// Caddyfile as they are. A start takes them for schild's when they are the
// routes the gateway holds, and the next route replaces them: no route is
// there twice.
func TestRoutesOfABuildBeforeTheHeaderLineAreReplaced(t *testing.T) {
	dir := apptest.ShortDir(t)
	kept := testRoute("kept", "http://127.0.0.1:1")
	if err := os.MkdirAll(filepath.Join(dir, "data"), 0o700); err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal([]routes.Route{kept})
	if err := os.WriteFile(filepath.Join(dir, "data", "routes.json"), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	sent := groupCaddyfile + "\n" + routes.RenderCaddyfile([]routes.Route{kept})
	b := &reloadBench{Harness: apptest.New(t, apptest.Options{Dir: dir, Listeners: true, Caddyfile: groupCaddyfile, SentCaddyfile: sent}), t: t}
	b.WaitFor("the ingress of the start runs", func() bool {
		_, err := b.App.ReloadIngress(false)
		return err == nil
	})
	runs := func(host string) bool {
		code, _ := b.body(host)
		return code == 502
	}
	if _, err := b.App.PutRoute(context.Background(), testRoute("extra", "http://127.0.0.1:1")); err != nil {
		t.Fatalf("a route behind a Caddyfile with the routes of the build before: %v", err)
	}
	if !runs("kept.example") || !runs("extra.example") || !b.served("shop.example") {
		t.Fatalf("the route of before runs: %v, the new one: %v, the website of the Caddyfile is served: %v", runs("kept.example"), runs("extra.example"), b.served("shop.example"))
	}
	if n := strings.Count(b.sent(), "# schild-route: kept\n"); n != 1 {
		t.Fatalf("the Caddyfile the gateway keeps holds the route of before %d times:\n%s", n, b.sent())
	}
	if base, generated := app.SplitRoutes([]byte(b.sent()), ""); string(base) != string(b.fill(groupCaddyfile)) || generated == nil {
		t.Fatalf("the Caddyfile before the routes is not the one of before:\n%s", base)
	}
}

// splitRoutes finds what schild wrote behind a Caddyfile and gives the text
// before it back as it was. What schild wrote is known by the digest of its
// header line, and blocks of a build before that line only when they are
// the routes the gateway holds. A text that only looks like schild's stays
// part of the Caddyfile. (Before, everything behind the first line that
// started like the block of a route was taken for schild's and replaced by
// the next load: review round 2, finding G.)
func TestSplitRoutes(t *testing.T) {
	rendered := routes.RenderCaddyfile([]routes.Route{testRoute("shop", "http://127.0.0.1:9001")})
	other := routes.RenderCaddyfile([]routes.Route{testRoute("blog", "http://127.0.0.1:9002")})
	header := app.RoutesHeader(rendered)
	site := "b.example {\n\trespond ok\n}\n"
	for _, tc := range []struct{ name, text, legacy, base, generated string }{
		{"no routes", "a {\n}\n", "", "a {\n}\n", ""},
		{"routes behind the header", "a {\n}\n\n" + header + rendered, "", "a {\n}\n", rendered},
		{"what ComposeRoutes wrote", string(app.ComposeRoutes([]byte("a {\n}"), rendered)), "", "a {\n}\n", rendered},
		{"nothing before the routes", header + rendered, "", "", rendered},
		{"routes of the build before, the ones the gateway holds", "a {\n}\n\n" + rendered, rendered, "a {\n}\n", rendered},
		{"routes of the build before, others than the gateway holds", "a {\n}\n\n" + rendered, other, "a {\n}\n\n" + rendered, ""},
		{"routes of the build before, nothing known of them", "a {\n}\n\n" + rendered, "", "a {\n}\n\n" + rendered, ""},
		{"a comment that starts like the block of a route, then a site", "a {\n}\n# schild-route: mine\n" + site, rendered, "a {\n}\n# schild-route: mine\n" + site, ""},
		{"the header of other blocks", "a {\n}\n\n" + app.RoutesHeader(other) + rendered, "", "a {\n}\n\n" + app.RoutesHeader(other) + rendered, ""},
		{"a site behind the blocks of the header", "a {\n}\n\n" + header + rendered + site, "", "a {\n}\n\n" + header + rendered + site, ""},
		{"blocks changed by hand", "a {\n}\n\n" + header + strings.Replace(rendered, "9001", "9009", 1), "", "a {\n}\n\n" + header + strings.Replace(rendered, "9001", "9009", 1), ""},
		{"a line that looks like the header, then schild's", "# schild-routes: sha256=00 mine\na {\n}\n\n" + header + rendered, "", "# schild-routes: sha256=00 mine\na {\n}\n", rendered},
		{"a comment that only looks like the mark", "a {\n\t# not a # schild-route: x\n}\n", "", "a {\n\t# not a # schild-route: x\n}\n", ""},
	} {
		base, generated := app.SplitRoutes([]byte(tc.text), tc.legacy)
		if string(base) != tc.base || string(generated) != tc.generated {
			t.Errorf("%s: before %q, routes %q; want %q and %q", tc.name, base, generated, tc.base, tc.generated)
		}
	}
}

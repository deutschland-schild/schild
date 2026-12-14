//go:build !release

package app_test

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	contract "github.com/deutschland-schild/schild/contract/cluster"
	"github.com/deutschland-schild/schild/contract/routes"
	"github.com/deutschland-schild/schild/gateway/internal/app"
	"github.com/deutschland-schild/schild/gateway/internal/apptest"
)

// What the second round of the independent review of 2026-12 found in the
// route sync (findings A, F, J and the note on 13), each with the failure
// it reproduced. The gateways note their loads instead of loading
// (app.FakeRouteLoads); the tests with a real Caddy are in
// routes_caddy_test.go.

// pendingHandover is two gateways of one group, in step, where web-1 held
// the route r before it had a group and cannot hand it over: every write of
// a route record fails on it. It returns once web-1 set out to write the
// record, so the route is on its list of the handover and nowhere else.
func pendingHandover(t *testing.T) (a, b *routeGateway) {
	t.Helper()
	gws := routeGateways(newGroup(t, "web-1", "web-2"))
	a, b = gws[0], gws[1]
	soloRoutes(t, a, testRoute("r", "http://127.0.0.1:9001"))
	tried := make(chan struct{})
	var once sync.Once
	a.loads.BeforePublish(func(string) { once.Do(func() { close(tried) }) })
	a.loads.FailPublish(1 << 20)
	a.start(t)
	a.h.WaitFor("the mesh of web-1 listens", func() bool { return a.h.App.Cluster.Addr() != "" })
	b.start(t)
	inService(t, a.groupNode, b.groupNode)
	select {
	case <-tried:
	case <-time.After(time.Minute):
		t.Fatal("web-1 did not set out to hand its route over")
	}
	a.loads.BeforePublish(nil)
	return a, b
}

// notes is the routes whose removal before the handover a gateway noted in
// cluster.db, by id, sorted.
func (g *routeGateway) notes(t *testing.T) string {
	t.Helper()
	m, err := g.h.App.Cluster.CancelledNew(contract.ClassRoutes)
	if err != nil {
		t.Fatal(err)
	}
	ids := make([]string, 0, len(m))
	for id := range m {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return strings.Join(ids, " ")
}

// restartInStep stops a gateway, runs what the test does while it is down,
// starts it again and waits until it is in step with its group.
func (g *routeGateway) restartInStep(t *testing.T, down func()) {
	t.Helper()
	if err := g.h.Stop(); err != nil {
		t.Fatal(err)
	}
	down()
	g.start(t)
	inService(t, g.groupNode)
	if !g.h.App.Cluster.Synced() {
		t.Fatalf("%s is in service and not in step: its look would hand nothing over, and the test would prove nothing", g.name)
	}
}

// A route a gateway held before it had a group is removed by a call while
// its handover is still to do. The call answers only when the removal is
// stored in cluster.db, so the route stays removed after a stop at any
// point behind that: before either file is written, between the two, and
// behind both. No record is written for it, so the other gateway never
// holds it. (Before, the removal was durable in the two files only. The
// call answered success when neither could be written, and after a restart
// the gateway read the route and the list again and handed the route over:
// it was back on both gateways. Review round 2, finding A.)
//
// A stop after a step is a file that the step did not write: the file next
// to it, which a write renames into place, is a directory.
func TestRouteRemovedBeforeItsHandoverStaysRemoved(t *testing.T) {
	app.Parallel(t)
	for _, tc := range []struct {
		name    string
		blocked []string
		// noted: the note is still in cluster.db when the gateway stops.
		noted bool
	}{
		{"a stop after the note, before either file", []string{"routes.json.tmp", "routes-handover.json.tmp"}, true},
		{"a stop after routes.json, before the list of the handover", []string{"routes-handover.json.tmp"}, true},
		{"a stop after the list of the handover, routes.json not written", []string{"routes.json.tmp"}, true},
		{"a stop after both files", nil, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, b := pendingHandover(t)
			dir := filepath.Join(a.dir, "data")
			for _, f := range tc.blocked {
				if err := os.Mkdir(filepath.Join(dir, f), 0o700); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := a.h.App.DeleteRoute(context.Background(), "r"); err != nil {
				t.Fatalf("the removal of a route that is still to hand over: %v", err)
			}
			if got := a.held() + "|" + a.loaded() + "|" + a.record("r"); got != "||none" {
				t.Fatalf("held, loaded and the record after the removal: %s", got)
			}
			if tc.noted {
				// The look does not take the note out while a file is behind.
				look(a)
				if got := a.notes(t); got != "r" {
					t.Errorf("the notes of cluster.db while a file is not written: %q, want the removed route", got)
				}
			}
			tried := a.loads.Attempts()
			a.restartInStep(t, func() {
				for _, f := range tc.blocked {
					if err := os.Remove(filepath.Join(dir, f)); err != nil {
						t.Fatal(err)
					}
				}
				a.loads.FailPublish(0)
			})
			// A gateway that is in step hands over in its look.
			look(a, b)
			if got := a.held() + "|" + a.record("r") + "|" + b.held() + "|" + b.record("r"); got != "|none||none" {
				t.Fatalf("after the restart the removed route is back: web-1 holds [%s] with record %s, web-2 holds [%s] with record %s",
					a.held(), a.record("r"), b.held(), b.record("r"))
			}
			if got := a.loads.Attempts(); got != tried {
				t.Errorf("web-1 set out %d times to write a record of the removed route", got-tried)
			}
			// The files say now what the note said, and the note is gone.
			if got := routesFile(t, a) + "|" + handoverList(t, a) + "|" + a.notes(t); got != "||" {
				t.Errorf("routes.json, the list of the handover and the notes after the restart: %s", got)
			}
		})
	}
}

// The removal of a route that is still to hand over cannot be stored: the
// call is refused with 503, the route stays held and loaded, and its
// handover goes on as if the call had not been made.
func TestRouteRemovalBeforeItsHandoverIsRefusedWhenItIsNotStored(t *testing.T) {
	app.Parallel(t)
	a, b := pendingHandover(t)
	const r = "r>http://127.0.0.1:9001"
	a.loads.FailStore("cancel", 1)
	if _, err := a.h.App.DeleteRoute(context.Background(), "r"); app.RouteCode(err) != app.RouteNotStored {
		t.Fatalf("a removal that cluster.db does not take: %v, want a refusal with the code %s", err, app.RouteNotStored)
	}
	if got := a.held() + "|" + a.loaded() + "|" + handoverList(t, a) + "|" + a.notes(t); got != r+"|"+r+"|r|" {
		t.Fatalf("held, loaded, the list of the handover and the notes after the refused removal: %s", got)
	}
	a.h.Login()
	a.loads.FailStore("cancel", 1)
	if code, _ := a.h.API("DELETE", "/routes/r", nil); code != 503 {
		t.Fatalf("the same removal by the API: %d, want 503", code)
	}
	a.restartInStep(t, func() { a.loads.FailPublish(0) })
	look(a)
	for _, g := range []*routeGateway{a, b} {
		g := g
		g.h.WaitFor(g.name+" holds the route whose removal was refused", func() bool { return g.held() == r && g.record("r") == r })
	}
}

// While a gateway removes a route that is still to hand over, another
// gateway sets a route with the same id. The look for a record of the group
// and the note of the removal are one step in cluster.db: the record is
// there, so nothing is noted, the call is refused, and the route of the
// group stands on both. A tombstone would have removed it.
//
// The order is forced: web-1 stops right before it writes its note, with
// the lock of its routes held, until the record of web-2 is in its store.
func TestRouteRemovedBeforeItsHandoverLeavesTheRouteOfTheGroup(t *testing.T) {
	app.Parallel(t)
	a, b := pendingHandover(t)
	gws := []*routeGateway{a, b}
	const theirs = "r>http://127.0.0.1:9022"
	var once sync.Once
	arrived := false
	a.loads.BeforeStore(func(step, id string) {
		if step != "cancel" {
			return
		}
		once.Do(func() {
			inStore := a.loads.Taken("r", false)
			b.put(t, "r", "http://127.0.0.1:9022")
			arrived = awaitTaken(inStore) && a.record("r") == theirs
		})
	})
	_, err := a.h.App.DeleteRoute(context.Background(), "r")
	a.loads.BeforeStore(nil)
	a.loads.OnTake(nil)
	if !arrived {
		t.Fatal("the record of web-2 did not arrive on web-1 before web-1 wrote its note: the order this test is for did not happen")
	}
	if app.RouteCode(err) != app.RouteNotStored {
		t.Fatalf("the removal of a route the group wrote a record of meanwhile: %v, want a refusal with the code %s", err, app.RouteNotStored)
	}
	if got := a.notes(t); got != "" {
		t.Fatalf("web-1 noted the removal although the group holds a record of the id: %q", got)
	}
	routesOn(t, gws, "the route of the group after the refused removal", theirs)
	for _, g := range gws {
		if got := g.record("r"); got != theirs {
			t.Errorf("%s: the record of the route is %s, want the route of web-2", g.name, got)
		}
	}
	if _, ok := replacedKeys(t, a.groupNode)["routes/r"]; !ok {
		t.Error("web-1 kept no copy of the route it held alone and the group replaced (cluster.db, table replaced)")
	}
}

// A note names the route it removed, by the digest of its JSON. A route
// with the same id and other values is another route, set later: the note
// does not stop its handover, and goes.
func TestNoteOfARemovedRouteDoesNotStopAnotherRouteWithItsID(t *testing.T) {
	app.Parallel(t)
	a, b := pendingHandover(t)
	const r = "r>http://127.0.0.1:9001"
	if err := a.h.App.Cluster.CancelNew(contract.ClassRoutes, "r", []byte("the digest of a route removed earlier")); err != nil {
		t.Fatal(err)
	}
	a.restartInStep(t, func() { a.loads.FailPublish(0) })
	a.h.WaitFor("web-1 handed the route over", func() bool { look(a); return a.record("r") == r })
	b.h.WaitFor("web-2 took the route", func() bool { return b.held() == r })
	if got := a.held() + "|" + a.notes(t); got != r+"|" {
		t.Fatalf("web-1 holds and notes after the handover: %s", got)
	}
}

// One route of the handover cannot be written. The routes behind it are
// handed over in the same look, and the one that failed is tried again.
// (Before, a look ended at the first write that failed, and it started with
// the same route every time: one route that could not be written held up
// every route behind it. Review round 2, note on finding 13.)
func TestHandoverGoesPastARouteThatCannotBeWritten(t *testing.T) {
	app.Parallel(t)
	gws := routeGateways(newGroup(t, "web-1", "web-2"))
	a, b := gws[0], gws[1]
	soloRoutes(t, a, testRoute("aa", "http://127.0.0.1:9001"), testRoute("bb", "http://127.0.0.1:9002"), testRoute("cc", "http://127.0.0.1:9003"))
	a.loads.FailPublishOf("aa", true)
	a.start(t)
	a.h.WaitFor("the mesh of web-1 listens", func() bool { return a.h.App.Cluster.Addr() != "" })
	b.start(t)
	inService(t, a.groupNode, b.groupNode)
	if !a.h.App.Cluster.Synced() {
		t.Fatal("web-1 is in service and not in step")
	}
	// One look of a gateway that is in step is one pass over the list.
	look(a)
	if got := a.record("aa") + "|" + a.record("bb") + "|" + a.record("cc"); got != "none|bb>http://127.0.0.1:9002|cc>http://127.0.0.1:9003" {
		t.Fatalf("the records of web-1 after a look in which the first route cannot be written: %s", got)
	}
	if got := handoverList(t, a); got != "aa" {
		t.Fatalf("the list of the handover: %q, want the route that failed", got)
	}
	b.h.WaitFor("web-2 took the two routes", func() bool { return b.held() == "bb>http://127.0.0.1:9002 cc>http://127.0.0.1:9003" })
	a.loads.FailPublishOf("aa", false)
	a.h.WaitFor("web-1 handed over the route that failed", func() bool { look(a); return a.record("aa") == "aa>http://127.0.0.1:9001" })
	a.h.WaitFor("the list of the handover of web-1 is empty", func() bool { look(a); return handoverList(t, a) == "" })
}

// A routes.json that cannot be read is no empty list for the reads either:
// the list and the single route answer 503 until the file is repaired.
// (Before, the list answered 200 with no routes and a single route 404, so
// a client took a gateway that did not know its routes for one without
// routes. Review round 2, finding F.)
func TestRoutesThatCannotBeReadAreNoEmptyList(t *testing.T) {
	app.Parallel(t)
	a := routeGateways(newGroup(t, "web-1"))[0]
	dir := filepath.Join(a.dir, "data")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "routes.json"), []byte("[{"), 0o600); err != nil {
		t.Fatal(err)
	}
	a.start(t)
	inService(t, a.groupNode)
	a.h.Login()
	if list, err := a.h.App.ListRoutes(); app.RouteCode(err) != app.RouteUnreadable || list != nil {
		t.Fatalf("the list while routes.json cannot be read: %v, %v; want a refusal with the code %s", list, err, app.RouteUnreadable)
	}
	if _, ok, err := a.h.App.GetRoute("shop"); app.RouteCode(err) != app.RouteUnreadable || ok {
		t.Fatalf("one route while routes.json cannot be read: held %v, %v; want a refusal with the code %s", ok, err, app.RouteUnreadable)
	}
	for _, path := range []string{"/routes", "/routes/shop"} {
		code, body := a.h.API("GET", path, nil)
		var p struct {
			Code string `json:"code"`
		}
		_ = json.Unmarshal(body, &p)
		if code != 503 || p.Code != "route_not_stored" {
			t.Fatalf("GET %s while routes.json cannot be read: %d %s, want 503 route_not_stored", path, code, p.Code)
		}
	}
	// Repaired, it is read without a restart.
	writeRoutesFile(t, a, testRoute("shop", "http://127.0.0.1:9001"))
	if code, _ := a.h.API("GET", "/routes", nil); code != 200 {
		t.Fatalf("GET /routes after the repair: %d", code)
	}
	if code, _ := a.h.API("GET", "/routes/shop", nil); code != 200 {
		t.Fatalf("GET /routes/shop after the repair: %d", code)
	}
	if code, _ := a.h.API("GET", "/routes/none", nil); code != 404 {
		t.Fatalf("GET of a route that is not there: %d, want 404", code)
	}
}

// rawRoutesFile is the rows of routes.json as they stand, by id.
func rawRoutesFile(t *testing.T, dataDir string) map[string][]string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(dataDir, "routes.json"))
	if err != nil {
		t.Fatal(err)
	}
	var rows []json.RawMessage
	if err := json.Unmarshal(raw, &rows); err != nil {
		t.Fatalf("routes.json: %v", err)
	}
	out := map[string][]string{}
	for _, row := range rows {
		var r routes.Route
		if err := json.Unmarshal(row, &r); err != nil {
			t.Fatal(err)
		}
		out[r.ID] = append(out[r.ID], strings.Join(r.Upstreams, ","))
	}
	return out
}

// routes.json holds a route that an older build took and this one does not:
// its upstream is longer than 256 bytes. The route is not loaded, and it is
// not lost: every write of the file keeps the row as it stands, until a
// call sets the id within the bounds or removes it. (Before, the row was
// left out of the view with a warning, and the next write of the file
// dropped it for good. Review round 2, finding F.)
func TestRouteOfAnOlderBuildStaysInRoutesJSON(t *testing.T) {
	app.Parallel(t)
	g := routeGateways(newGroup(t, "web-1"))[0]
	dir := filepath.Join(g.dir, "data")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	long := "http://" + strings.Repeat("x", 300)
	old := func() {
		writeRoutesFile(t, g, testRoute("shop", "http://127.0.0.1:9001"), testRoute("long", long))
	}
	solo := func() *routeGateway {
		return &routeGateway{groupNode: &groupNode{dir: g.dir, name: "alone", h: apptest.New(t, apptest.Options{Dir: g.dir})}, loads: g.loads}
	}
	ctx := context.Background()
	const shop = "shop>http://127.0.0.1:9001"

	old()
	s := solo()
	if got := s.held(); got != shop {
		t.Fatalf("the gateway holds [%s], want the route that keeps the bounds", got)
	}
	if _, ok, err := s.h.App.GetRoute("long"); ok || err != nil {
		t.Fatalf("the route that does not keep the bounds: held %v, %v; want not held and no error", ok, err)
	}
	s.put(t, "blog", "http://127.0.0.1:9002")
	s.del(t, "shop")
	look(s)
	if got := rawRoutesFile(t, dir); len(got) != 2 || len(got["long"]) != 1 || got["long"][0] != long || len(got["blog"]) != 1 {
		t.Fatalf("routes.json after two writes: %v, want the route set and the row of the older build as it stood", got)
	}
	if got := s.loaded(); got != "blog>http://127.0.0.1:9002" {
		t.Fatalf("the gateway loaded [%s]: the row of the older build is not loaded", got)
	}
	// A removal by a call takes the row out of the file.
	if _, err := s.h.App.DeleteRoute(ctx, "long"); err != nil {
		t.Fatalf("the removal of the row of the older build: %v", err)
	}
	if got := rawRoutesFile(t, dir); len(got) != 1 || len(got["long"]) != 0 {
		t.Fatalf("routes.json after the removal: %v", got)
	}
	if _, err := s.h.App.DeleteRoute(ctx, "long"); !os.IsNotExist(err) {
		t.Fatalf("the removal of a route that is not there any more: %v, want not found", err)
	}
	if err := s.h.Stop(); err != nil {
		t.Fatal(err)
	}

	// A call that sets the id within the bounds takes the place of the row.
	old()
	s = solo()
	s.put(t, "long", "http://127.0.0.1:9003")
	if got := rawRoutesFile(t, dir); len(got["long"]) != 1 || got["long"][0] != "http://127.0.0.1:9003" {
		t.Fatalf("routes.json after the id was set again: %v", got)
	}
	if err := s.h.Stop(); err != nil {
		t.Fatal(err)
	}

	// The row cannot be taken out while the file cannot be written: the
	// call is refused, and the row is still there after a restart.
	old()
	s = solo()
	unblock := blockRoutesFile(t, dir)
	if _, err := s.h.App.DeleteRoute(ctx, "long"); app.RouteCode(err) != app.RouteNotStored {
		t.Fatalf("the removal of the row while the file is not written: %v, want a refusal with the code %s", err, app.RouteNotStored)
	}
	unblock()
	if got := rawRoutesFile(t, dir); len(got["long"]) != 1 || got["long"][0] != long {
		t.Fatalf("routes.json after the refused removal: %v", got)
	}
}

// In a group the record of a route replaces a row of routes.json with its
// id that does not keep the bounds, and the gateway keeps a copy of the row
// (cluster.db, table replaced).
func TestRecordReplacesARouteOfAnOlderBuild(t *testing.T) {
	app.Parallel(t)
	gws := routeGateways(newGroup(t, "web-1", "web-2"))
	a, b := gws[0], gws[1]
	dir := filepath.Join(b.dir, "data")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	writeRoutesFile(t, b, testRoute("long", "http://"+strings.Repeat("x", 300)))
	a.start(t)
	a.h.WaitFor("the mesh of web-1 listens", func() bool { return a.h.App.Cluster.Addr() != "" })
	b.start(t)
	inService(t, a.groupNode, b.groupNode)
	look(b)
	if got := b.held() + "|" + handoverList(t, b); got != "|" {
		t.Fatalf("web-2 holds and has to hand over: %s; the row that does not keep the bounds is neither", got)
	}
	a.put(t, "long", "http://127.0.0.1:9001")
	routesOn(t, gws, "the route of the group", "long>http://127.0.0.1:9001")
	b.h.WaitFor("routes.json of web-2 holds the route of the group alone", func() bool {
		look(b)
		got := rawRoutesFile(t, dir)
		return len(got) == 1 && len(got["long"]) == 1 && got["long"][0] == "http://127.0.0.1:9001"
	})
	if _, ok := replacedKeys(t, b.groupNode)["routes/long"]; !ok {
		t.Error("web-2 kept no copy of the row the record replaced (cluster.db, table replaced)")
	}
}

// A call whose durable step cannot be taken now loads nothing: the look
// comes before the load. On a gateway of a group cluster.db takes no write,
// on a single gateway routes.json cannot be written. (Before, the call
// loaded its routes into Caddy, found that it could not store them and
// loaded the routes of before again: requests could reach a route of a call
// that answered 503. Review round 2, finding J.)
func TestRouteCallThatCannotBeStoredLoadsNothing(t *testing.T) {
	app.Parallel(t)
	ctx := context.Background()
	refused := func(g *routeGateway, what string) {
		t.Helper()
		_, loads := g.loads.Last()
		tried := g.loads.Attempts()
		if _, err := g.h.App.PutRoute(ctx, testRoute("blog", "http://127.0.0.1:9002")); app.RouteCode(err) != app.RouteNotStored {
			t.Fatalf("%s: a route: %v, want a refusal with the code %s", what, err, app.RouteNotStored)
		}
		if _, err := g.h.App.DeleteRoute(ctx, "shop"); app.RouteCode(err) != app.RouteNotStored {
			t.Fatalf("%s: a removal: %v, want a refusal with the code %s", what, err, app.RouteNotStored)
		}
		if _, n := g.loads.Last(); n != loads {
			t.Fatalf("%s: the gateway loaded %d times for two calls it refused, want no load", what, n-loads)
		}
		if n := g.loads.Attempts(); n != tried {
			t.Fatalf("%s: the gateway set out %d times to write a record", what, n-tried)
		}
		if got := g.held() + "|" + g.loaded(); got != "shop>http://127.0.0.1:9001|shop>http://127.0.0.1:9001" {
			t.Fatalf("%s: held and loaded after two refused calls: %s", what, got)
		}
	}

	a, b := routePair(t)
	a.put(t, "shop", "http://127.0.0.1:9001")
	routesOn(t, []*routeGateway{a, b}, "the route before", "shop>http://127.0.0.1:9001")
	a.loads.FailStore("probe", 2)
	refused(a, "cluster.db takes no write")
	if got := b.held(); got != "shop>http://127.0.0.1:9001" {
		t.Fatalf("web-2 holds [%s] after two refused calls on web-1", got)
	}

	g := routeGateways(newGroup(t, "alone"))[0]
	s := &routeGateway{groupNode: &groupNode{dir: g.dir, name: "alone", h: apptest.New(t, apptest.Options{Dir: g.dir})}, loads: g.loads}
	s.put(t, "shop", "http://127.0.0.1:9001")
	unblock := blockRoutesFile(t, filepath.Join(g.dir, "data"))
	refused(s, "routes.json cannot be written")
	unblock()
	s.put(t, "blog", "http://127.0.0.1:9002")
}

// Records of routes keep arriving, each 100 ms after the one before, which
// is less than the debounce of 150 ms. The load is put off by 150 ms per
// record and for one second at most: a load runs one second after the first
// record that waits, to the millisecond, for as long as the stream lasts.
// A record on its own is loaded 150 ms after it came.
//
// The clock of the loads is the test's: it says when each record came and
// when each load ran on the gateway that takes the records, whatever the
// machine does. (Before, this test measured the sender on the wall clock,
// skipped on a slow machine and under the race detector, and passed with
// two loads in 3.5 s: review round 2, test notes.)
func TestRecordsThatKeepArrivingDoNotPutTheLoadOffForEver(t *testing.T) {
	app.Parallel(t)
	a, b := routePair(t)
	gws := []*routeGateway{a, b}
	a.put(t, "shop", "http://127.0.0.1:9000")
	routesOn(t, gws, "the route before", "shop>http://127.0.0.1:9000")

	clock := app.NewRouteClock()
	start := clock.Now()
	b.loads.Clock(clock)
	var mu sync.Mutex
	var ran []time.Duration
	b.loads.OnLoad(func() {
		mu.Lock()
		defer mu.Unlock()
		ran = append(ran, clock.Now().Sub(start))
	})
	loads := func() string {
		mu.Lock()
		defer mu.Unlock()
		return fmt.Sprint(ran)
	}
	last := ""
	// record sets the route on web-1 and returns once web-2 took the record,
	// at the time the clock stands at.
	record := func(i int) {
		last = fmt.Sprintf("http://127.0.0.1:%d", 9001+i)
		a.put(t, "shop", last)
		b.h.WaitFor("web-2 took the record", func() bool { return b.held() == "shop>"+last })
	}
	// 40 records, at 0 ms, 100 ms, ... 3900 ms.
	for i := 0; i < 40; i++ {
		record(i)
		clock.Advance(100 * time.Millisecond)
	}
	if got, want := loads(), fmt.Sprint([]time.Duration{time.Second, 2 * time.Second, 3 * time.Second, 4 * time.Second}); got != want {
		t.Fatalf("web-2 took a record every 100 ms for 4 s and loaded at %s, want %s: one second after the first record that waits", got, want)
	}
	if got := b.loaded(); got != "shop>"+last {
		t.Fatalf("web-2 loaded [%s] at the end of the stream, want the last record", got)
	}
	// One record on its own, at 4000 ms: loaded 150 ms later, not before.
	record(40)
	clock.Advance(149 * time.Millisecond)
	if got, want := loads(), fmt.Sprint([]time.Duration{time.Second, 2 * time.Second, 3 * time.Second, 4 * time.Second}); got != want {
		t.Fatalf("web-2 loaded at %s: a record was loaded less than 150 ms after it came", got)
	}
	clock.Advance(time.Millisecond)
	if got, want := loads(), fmt.Sprint([]time.Duration{time.Second, 2 * time.Second, 3 * time.Second, 4 * time.Second, 4150 * time.Millisecond}); got != want {
		t.Fatalf("web-2 loaded at %s, want %s: a record on its own is loaded 150 ms after it came", got, want)
	}
	b.loads.OnLoad(nil)
	b.loads.Clock(nil)
	routesOn(t, gws, "after the stream", "shop>"+last)
}

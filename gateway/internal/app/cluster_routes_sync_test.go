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

	"github.com/deutschland-schild/schild/contract/routes"
	"github.com/deutschland-schild/schild/gateway/internal/app"
	"github.com/deutschland-schild/schild/gateway/internal/apptest"
)

// What the route sync guarantees (the top of routes.go), each with the
// failure an independent review of 2026-12 reproduced. The gateways note
// their loads instead of loading (app.FakeRouteLoads); the tests with a
// real Caddy are in routes_caddy_test.go.

// routesFile is routes.json of a gateway as it is on disk, as "id>upstream".
func routesFile(t *testing.T, g *routeGateway) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(g.dir, "data", "routes.json"))
	if os.IsNotExist(err) {
		return ""
	}
	if err != nil {
		t.Fatal(err)
	}
	var list []routes.Route
	if err := json.Unmarshal(raw, &list); err != nil {
		t.Fatalf("%s: routes.json: %v", g.name, err)
	}
	var out []string
	for _, r := range list {
		out = append(out, r.ID+">"+strings.Join(r.Upstreams, ","))
	}
	sort.Strings(out)
	return strings.Join(out, " ")
}

// writeRoutesFile writes routes.json of a gateway that does not run.
func writeRoutesFile(t *testing.T, g *routeGateway, list ...routes.Route) {
	t.Helper()
	raw, err := json.Marshal(list)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(g.dir, "data", "routes.json"), raw, 0o600); err != nil {
		t.Fatal(err)
	}
}

// blockRoutesFile makes every write of routes.json of a gateway fail until
// the function returned is called: the file next to it, which a write
// renames into place, is a directory.
func blockRoutesFile(t *testing.T, dataDir string) (unblock func()) {
	t.Helper()
	tmp := filepath.Join(dataDir, "routes.json.tmp")
	if err := os.Mkdir(tmp, 0o700); err != nil {
		t.Fatal(err)
	}
	return func() {
		t.Helper()
		if err := os.Remove(tmp); err != nil {
			t.Fatal(err)
		}
	}
}

// handoverList is the list of the routes a gateway has to hand over, as it
// is on disk; "none" without the file.
func handoverList(t *testing.T, g *routeGateway) string {
	t.Helper()
	raw, err := os.ReadFile(app.RouteHandoverPath(filepath.Join(g.dir, "data")))
	if os.IsNotExist(err) {
		return "none"
	}
	if err != nil {
		t.Fatal(err)
	}
	var f struct {
		Handover []string `json:"handover"`
	}
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatalf("%s: the list of the handover: %v", g.name, err)
	}
	return strings.Join(f.Handover, " ")
}

// look runs the look of the routes on every gateway, more than once: what
// a look started, the next one ends.
func look(gws ...*routeGateway) {
	for i := 0; i < 3; i++ {
		for _, g := range gws {
			g.h.App.SyncRoutes()
		}
	}
}

func conflictsOf(g *routeGateway) string {
	var out []string
	for _, c := range g.h.App.RouteConflicts() {
		out = append(out, c.ID+" lost "+c.Host+" to "+c.HeldBy)
	}
	return strings.Join(out, "; ")
}

// A call whose record cannot be written is refused, and nothing changed:
// the gateway holds and runs what it did before, and keeps nothing to write
// later. (Before, the call answered that the route held, and the gateway
// wrote the record again every second with a new clock. Written after the
// other gateway had removed the route, that record brought the route back on
// both: review finding 4. After a restart the gateway took what to write
// from routes.json and could write the opposite: finding 3.)
func TestRouteCallIsRefusedWhenItsRecordIsNotWritten(t *testing.T) {
	app.Parallel(t)
	a, b := routePair(t)
	gws := []*routeGateway{a, b}
	ctx := context.Background()
	const first = "shop>http://127.0.0.1:9001"
	a.put(t, "shop", "http://127.0.0.1:9001")
	routesOn(t, gws, "the route before the failure", first)

	refused := func(what string, err error) {
		t.Helper()
		if app.RouteCode(err) != app.RouteNotStored {
			t.Fatalf("%s: got %v, want a refusal with the code %s", what, err, app.RouteNotStored)
		}
		if a.held() != first || a.loaded() != first || routesFile(t, a) != first {
			t.Fatal(routesReport(what+": the refused call changed web-1 (routes.json: ["+routesFile(t, a)+"])", gws, "shop"))
		}
	}
	a.loads.FailPublish(1 << 20)
	_, n := a.loads.Last()
	tried := a.loads.Attempts()
	_, err := a.h.App.PutRoute(ctx, testRoute("shop", "http://127.0.0.1:9011"))
	refused("a change whose record is not written", err)
	if _, after := a.loads.Last(); after != n+2 {
		t.Fatalf("web-1 loaded %d times for the refused change, want 2: the change, and the routes of before again", after-n)
	}
	_, err = a.h.App.PutRoute(ctx, testRoute("blog", "http://127.0.0.1:9002"))
	refused("a new route whose record is not written", err)
	_, err = a.h.App.DeleteRoute(ctx, "shop")
	refused("a removal whose record is not written", err)
	if got := b.held(); got != first {
		t.Fatalf("web-2 holds [%s] after three refused calls on web-1", got)
	}

	// The other gateway removes the route. Nothing of web-1 comes after it,
	// neither when its writes succeed again nor after a restart.
	b.del(t, "shop")
	routesOn(t, gws, "the route removed on web-2")
	a.loads.FailPublish(0)
	look(a, b)
	routesOn(t, gws, "after the writes of web-1 succeed again")
	if err := a.h.Stop(); err != nil {
		t.Fatal(err)
	}
	a.start(t)
	inService(t, a.groupNode)
	look(a, b)
	routesOn(t, gws, "after a restart of web-1")
	for _, g := range gws {
		if got := g.record("shop"); got != "removed" {
			t.Errorf("%s: the record of the route is %s, want the removal of web-2", g.name, got)
		}
	}
	if got := a.loads.Attempts() - tried; got != 3 {
		t.Errorf("web-1 set out %d times to write a record, want 3: one per refused call, and none later", got)
	}
}

// The gateway stops after the record of a change is written and before
// routes.json is: the record is the state, and the start builds the view
// from it. A put and a removal, on the gateway the calls were made on.
func TestRouteRecordStandsWhenTheFileIsNotWritten(t *testing.T) {
	app.Parallel(t)
	a, b := routePair(t)
	gws := []*routeGateway{a, b}
	a.put(t, "shop", "http://127.0.0.1:9001")
	routesOn(t, gws, "the route before", "shop>http://127.0.0.1:9001")

	unblock := blockRoutesFile(t, filepath.Join(a.dir, "data"))
	a.put(t, "blog", "http://127.0.0.1:9002")
	a.del(t, "shop")
	routesOn(t, gws, "a put and a removal whose records are written and whose file is not", "blog>http://127.0.0.1:9002")
	if got := routesFile(t, a); got != "shop>http://127.0.0.1:9001" {
		t.Fatalf("routes.json of web-1 was written: [%s]", got)
	}
	// Both stop: web-1 starts with nothing but its own store.
	for _, g := range gws {
		if err := g.h.Stop(); err != nil {
			t.Fatal(err)
		}
	}
	unblock()
	a.start(t)
	look(a)
	if got := a.held(); got != "blog>http://127.0.0.1:9002" {
		t.Fatalf("web-1 after its start holds [%s], the records say [blog>http://127.0.0.1:9002]", got)
	}
	if got := routesFile(t, a); got != "blog>http://127.0.0.1:9002" {
		t.Fatalf("routes.json of web-1 after its start: [%s]", got)
	}
	if got := a.loaded(); got != "blog>http://127.0.0.1:9002" {
		t.Fatalf("web-1 after its start loaded [%s]", got)
	}
}

// The gateway that takes a record cannot write routes.json. It holds the
// route in its memory, and the look writes the file once it can. When it
// stops before that, the start builds the view from the records. (Before,
// the records of both gateways named the removal and the gateway that took
// it listed the route for good: review finding 5.)
func TestRouteTakenStandsWhenTheFileIsNotWritten(t *testing.T) {
	app.Parallel(t)
	a, b := routePair(t)
	gws := []*routeGateway{a, b}
	a.put(t, "shop", "http://127.0.0.1:9001")
	a.put(t, "blog", "http://127.0.0.1:9002")
	const both = "blog>http://127.0.0.1:9002 shop>http://127.0.0.1:9001"
	routesOn(t, gws, "the routes before", strings.Fields(both)...)

	// Without a restart: the look writes the file.
	unblock := blockRoutesFile(t, filepath.Join(b.dir, "data"))
	a.put(t, "third", "http://127.0.0.1:9003")
	routesOn(t, gws, "a route taken while routes.json cannot be written", append(strings.Fields(both), "third>http://127.0.0.1:9003")...)
	look(b)
	if got := routesFile(t, b); got != both {
		t.Fatalf("routes.json of web-2 was written: [%s]", got)
	}
	unblock()
	look(b)
	if got := routesFile(t, b); got != both+" third>http://127.0.0.1:9003" {
		t.Fatalf("the look did not write routes.json of web-2: [%s]", got)
	}

	// With a restart: the removal web-2 took is in its store and not in its
	// file.
	unblock = blockRoutesFile(t, filepath.Join(b.dir, "data"))
	a.del(t, "shop")
	a.del(t, "third")
	routesOn(t, gws, "removals taken while routes.json cannot be written", "blog>http://127.0.0.1:9002")
	for _, g := range gws {
		if err := g.h.Stop(); err != nil {
			t.Fatal(err)
		}
	}
	unblock()
	if got := routesFile(t, b); got != both+" third>http://127.0.0.1:9003" {
		t.Fatalf("routes.json of web-2 before its start: [%s]", got)
	}
	b.start(t)
	look(b)
	if got := b.held(); got != "blog>http://127.0.0.1:9002" {
		t.Fatalf("web-2 after its start holds [%s], its records say [blog>http://127.0.0.1:9002]", got)
	}
	if got := b.record("shop"); got != "removed" {
		t.Fatalf("the record of the removed route on web-2: %s", got)
	}
}

// A routes.json that says something else than the records, in each way it
// can: a route with another upstream, a route the group removed, a route
// that is missing. The start puts all three right from the gateway's own
// store, before it reaches a member.
func TestGatewayBuildsItsRoutesFromTheRecordsAtItsStart(t *testing.T) {
	app.Parallel(t)
	a, b := routePair(t)
	gws := []*routeGateway{a, b}
	a.put(t, "shop", "http://127.0.0.1:9001")
	a.put(t, "blog", "http://127.0.0.1:9002")
	b.put(t, "gone", "http://127.0.0.1:9003")
	const want = "blog>http://127.0.0.1:9002 shop>http://127.0.0.1:9001"
	// web-1 removes a route of web-2: it has to hold the route first.
	routesOn(t, gws, "the route of web-2 on both", append(strings.Fields(want), "gone>http://127.0.0.1:9003")...)
	a.del(t, "gone")
	routesOn(t, gws, "the routes before", strings.Fields(want)...)
	for _, g := range gws {
		if err := g.h.Stop(); err != nil {
			t.Fatal(err)
		}
	}
	writeRoutesFile(t, b, testRoute("shop", "http://127.0.0.1:9999"), testRoute("gone", "http://127.0.0.1:9003"))
	b.start(t)
	look(b)
	if b.h.App.Cluster.Synced() {
		t.Fatal("web-2 is in step although web-1 does not run")
	}
	if got := b.held(); got != want {
		t.Fatalf("web-2 after its start holds [%s], its records say [%s]", got, want)
	}
	if got := b.loaded(); got != want {
		t.Fatalf("web-2 after its start loaded [%s]", got)
	}
	if got := routesFile(t, b); got != want {
		t.Fatalf("routes.json of web-2 after its start: [%s]", got)
	}
}

// A gateway that was away longer than a removal is remembered takes the
// routes of its group whole: a route the group removed meanwhile is gone
// although no record says so any more, a route the group changed is the
// group's, a route the group still holds stays. What it gives up is kept in
// cluster.db. (Before, it came back in service with the removed route and
// kept it: review finding 6.)
func TestGatewayAwayTooLongTakesTheRoutesOfItsGroup(t *testing.T) {
	app.Parallel(t)
	a, b := routePair(t)
	gws := []*routeGateway{a, b}
	a.put(t, "gone", "http://127.0.0.1:9001")
	a.put(t, "kept", "http://127.0.0.1:9002")
	b.put(t, "changed", "http://127.0.0.1:9003")
	routesOn(t, gws, "the routes before", "gone>http://127.0.0.1:9001", "kept>http://127.0.0.1:9002", "changed>http://127.0.0.1:9003")
	if err := b.h.Stop(); err != nil {
		t.Fatal(err)
	}
	a.del(t, "gone")
	a.put(t, "changed", "http://127.0.0.1:9013")
	// 31 days pass: the group forgot the removal, and web-2 was not in step.
	execCluster(t, a.clusterDir(), `DELETE FROM records WHERE class = 'routes' AND deleted = 1`)
	execCluster(t, b.clusterDir(), `UPDATE meta SET v = ? WHERE k = 'mark:in_step_at'`, fmt.Sprint(time.Now().Add(-31*24*time.Hour).UnixMilli()))
	b.start(t)
	if !b.h.App.Cluster.Stale() {
		t.Fatal("web-2 does not take itself for a node that was away too long")
	}
	inService(t, b.groupNode)
	routesOn(t, gws, "a gateway back after 31 days", "kept>http://127.0.0.1:9002", "changed>http://127.0.0.1:9013")
	for _, g := range gws {
		if got := g.record("gone"); got != "none" {
			t.Errorf("%s: the record of the route the group removed and forgot: %s", g.name, got)
		}
	}
	if _, ok := replacedKeys(t, b.groupNode)["routes/gone"]; !ok {
		t.Error("web-2 kept no copy of the route it gave up (cluster.db, table replaced)")
	}
}

// A former member comes back with a new cluster directory and its old
// routes.json. Its routes were the group's, so it hands none over: a route
// the group removed meanwhile does not come back, also when the group has
// forgotten the removal. (The handover of the build before took every route
// without a record for one the gateway set alone.)
func TestFormerMemberWithANewClusterDirectoryHandsNothingOver(t *testing.T) {
	app.Parallel(t)
	a, b := routePair(t)
	gws := []*routeGateway{a, b}
	a.put(t, "gone", "http://127.0.0.1:9001")
	b.put(t, "kept", "http://127.0.0.1:9002")
	routesOn(t, gws, "the routes before", "gone>http://127.0.0.1:9001", "kept>http://127.0.0.1:9002")
	if got := handoverList(t, b); got != "" {
		t.Fatalf("the list of the handover of a member: %q, want an empty list", got)
	}
	if err := b.h.Stop(); err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(b.clusterDir()); err != nil {
		t.Fatal(err)
	}
	a.del(t, "gone")
	execCluster(t, a.clusterDir(), `DELETE FROM records WHERE class = 'routes' AND deleted = 1`)
	b.start(t)
	inService(t, b.groupNode)
	look(a, b)
	routesOn(t, gws, "a former member back with a new cluster directory", "kept>http://127.0.0.1:9002")
	for _, g := range gws {
		if got := g.record("gone"); got != "none" {
			t.Errorf("%s: a record of the route the group removed: %s", g.name, got)
		}
	}
}

// Every gateway of a group was away longer than a removal is remembered,
// and each dropped its records of the routes at its start. Nobody holds the
// state to take: the gateway that comes in step first, with a new group,
// hands over the routes it holds, and none is lost. (A gateway that comes in
// step after it takes them from it, as it takes the settings.)
func TestGroupAwayTooLongKeepsItsRoutes(t *testing.T) {
	app.Parallel(t)
	a, b := routePair(t)
	gws := []*routeGateway{a, b}
	a.put(t, "shop", "http://127.0.0.1:9001")
	b.put(t, "blog", "http://127.0.0.1:9002")
	const want = "blog>http://127.0.0.1:9002 shop>http://127.0.0.1:9001"
	routesOn(t, gws, "the routes before", strings.Fields(want)...)
	for _, g := range gws {
		if err := g.h.Stop(); err != nil {
			t.Fatal(err)
		}
	}
	for _, g := range gws {
		execCluster(t, g.clusterDir(), `UPDATE meta SET v = ? WHERE k = 'mark:in_step_at'`, fmt.Sprint(time.Now().Add(-31*24*time.Hour).UnixMilli()))
	}
	a.start(t)
	a.h.WaitFor("the mesh of web-1 listens", func() bool { return a.h.App.Cluster.Addr() != "" })
	b.start(t)
	inService(t, a.groupNode, b.groupNode)
	if !a.h.App.Cluster.Stale() || !b.h.App.Cluster.Stale() {
		t.Fatal("the gateways do not take themselves for nodes that were away too long")
	}
	if a.h.App.Cluster.TakesGroupState() && b.h.App.Cluster.TakesGroupState() {
		t.Fatal("both gateways take the state of the group from the other: none came in step with a new group")
	}
	look(a, b)
	routesOn(t, gws, "a group back after 31 days", strings.Fields(want)...)
	for _, g := range gws {
		for _, id := range []string{"shop", "blog"} {
			if got := g.record(id); !strings.HasPrefix(got, id+">") {
				t.Errorf("%s: the record of %s: %s", g.name, id, got)
			}
		}
	}
}

// A gateway brings a route into a new group, and its handover fails for a
// while. Meanwhile the other gateway sets a route of that id and removes
// it. The handover ends with the first record of the group for the id: the
// route does not come back when the writes succeed again. (Before, the
// route to hand over was a pending write like a change made by a call, and
// its record, written later, replaced the removal: review finding 4.)
func TestHandoverEndsWhenTheGroupWritesTheRoute(t *testing.T) {
	app.Parallel(t)
	gws := routeGateways(newGroup(t, "web-1", "web-2"))
	a, b := gws[0], gws[1]
	soloRoutes(t, a, testRoute("old", "http://127.0.0.1:9001"))
	a.loads.FailPublish(1 << 20)
	a.start(t)
	a.h.WaitFor("the mesh of web-1 listens", func() bool { return a.h.App.Cluster.Addr() != "" })
	b.start(t)
	inService(t, a.groupNode, b.groupNode)
	a.h.WaitFor("web-1 set out to hand its route over", func() bool { return a.loads.Attempts() > 0 })
	if got := handoverList(t, a); got != "old" {
		t.Fatalf("the list of the handover of web-1: %q, want the route it held alone", got)
	}
	if got := b.held(); got != "" {
		t.Fatalf("web-2 holds [%s] although the handover failed", got)
	}

	b.put(t, "old", "http://127.0.0.1:9022")
	a.h.WaitFor("web-1 took the route of the group", func() bool { return a.held() == "old>http://127.0.0.1:9022" })
	b.del(t, "old")
	a.h.WaitFor("web-1 took the removal", func() bool { return a.record("old") == "removed" && a.held() == "" })
	look(a)
	if got := handoverList(t, a); got != "" {
		t.Fatalf("the list of the handover of web-1 after the group wrote the route: %q", got)
	}
	tried := a.loads.Attempts()
	a.loads.FailPublish(0)
	// Longer than the wait after its failures would be.
	deadline := time.Now().Add(2500 * time.Millisecond)
	for time.Now().Before(deadline) {
		look(a, b)
		time.Sleep(50 * time.Millisecond)
	}
	routesOn(t, gws, "after the writes of web-1 succeed again")
	if got := a.loads.Attempts(); got != tried {
		t.Errorf("web-1 set out %d more times to write a record of a route the group removed", got-tried)
	}
	for _, g := range gws {
		if got := g.record("old"); got != "removed" {
			t.Errorf("%s: the record of the route is %s, want the removal", g.name, got)
		}
	}
	if _, ok := replacedKeys(t, a.groupNode)["routes/old"]; !ok {
		t.Error("web-1 kept no copy of the route it held alone and the group replaced (cluster.db, table replaced)")
	}
}

// A handover that failed is still to do after a restart: the list of the
// routes to hand over is a file of its own, and it is empty once they are
// written.
func TestHandoverGoesOnAfterARestart(t *testing.T) {
	app.Parallel(t)
	gws := routeGateways(newGroup(t, "web-1", "web-2"))
	a, b := gws[0], gws[1]
	soloRoutes(t, a, testRoute("old", "http://127.0.0.1:9001"))
	a.loads.FailPublish(1 << 20)
	a.start(t)
	a.h.WaitFor("the mesh of web-1 listens", func() bool { return a.h.App.Cluster.Addr() != "" })
	b.start(t)
	inService(t, a.groupNode, b.groupNode)
	a.h.WaitFor("web-1 set out to hand its route over", func() bool { return a.loads.Attempts() > 0 })
	if got := a.held() + "|" + b.held() + "|" + handoverList(t, a); got != "old>http://127.0.0.1:9001||old" {
		t.Fatalf("web-1, web-2 and the list of the handover while it fails: %s", got)
	}
	if err := a.h.Stop(); err != nil {
		t.Fatal(err)
	}
	a.loads.FailPublish(0)
	a.start(t)
	inService(t, a.groupNode)
	routesSettle(t, gws, "a route whose handover failed before a restart", func(g *routeGateway) bool {
		return g.held() == "old>http://127.0.0.1:9001" && g.record("old") == "old>http://127.0.0.1:9001"
	}, "old")
	a.h.WaitFor("the list of the handover of web-1 is empty", func() bool { return handoverList(t, a) == "" })
}

// Two gateways each take a route with the same host in the same moment:
// neither knows of the other's, so neither call is refused. Every gateway
// then decides the same way which of the two runs: the one whose record is
// earlier. The other stays stored and is named. Routes that share no host
// are loaded as ever. Both ways out work: one of the two gets other hosts,
// or one is removed. (Before, every gateway held both and loaded neither,
// each went on with what it ran, and no other route could be loaded:
// review finding 7.)
//
// The order is forced: web-1 stops right before it writes its record until
// web-2 has written its own, which is the earlier one then. The ids are
// chosen so that the order of the ids is the other way round.
func TestTwoRoutesWithOneHostSetOnTwoGateways(t *testing.T) {
	app.Parallel(t)
	a, b := routePair(t)
	gws := []*routeGateway{a, b}
	ctx := context.Background()
	// atOnce sets late on web-1 and early on web-2, with the record of
	// early written first.
	atOnce := func(late, early routes.Route) {
		t.Helper()
		var once sync.Once
		written := false
		a.loads.BeforePublish(func(string) {
			once.Do(func() {
				_, err := b.h.App.PutRoute(ctx, early)
				written = err == nil
			})
		})
		_, err := a.h.App.PutRoute(ctx, late)
		a.loads.BeforePublish(nil)
		if err != nil || !written {
			t.Fatalf("two routes with one host at the same moment: web-1 %v, web-2 wrote its record first: %v", err, written)
		}
	}
	state := func(what, held, loaded, conflicts string) {
		t.Helper()
		routesSettle(t, gws, what+": want held ["+held+"], loaded ["+loaded+"], not loaded ["+conflicts+"]", func(g *routeGateway) bool {
			return g.held() == held && g.loaded() == loaded && conflictsOf(g) == conflicts
		})
	}

	late, early := testRoute("a-late", "http://127.0.0.1:9001"), testRoute("b-early", "http://127.0.0.1:9002")
	early.Hosts = late.Hosts
	atOnce(late, early)
	state("two routes with one host",
		"a-late>http://127.0.0.1:9001 b-early>http://127.0.0.1:9002", "b-early>http://127.0.0.1:9002", "a-late lost a-late.example to b-early")

	// Another route is loaded as ever, on both.
	b.put(t, "other", "http://127.0.0.1:9003")
	state("a route that shares no host, set while two routes share one",
		"a-late>http://127.0.0.1:9001 b-early>http://127.0.0.1:9002 other>http://127.0.0.1:9003",
		"b-early>http://127.0.0.1:9002 other>http://127.0.0.1:9003", "a-late lost a-late.example to b-early")

	// A call is refused for a route that shares a host with a route held.
	third := testRoute("third", "http://127.0.0.1:9004")
	third.Hosts = late.Hosts
	if _, err := a.h.App.PutRoute(ctx, third); app.RouteCode(err) != app.RouteHostTaken {
		t.Fatalf("a third route with the host: %v, want a refusal with the code %s", err, app.RouteHostTaken)
	}
	if _, err := b.h.App.PutRoute(ctx, testRoute("a-late", "http://127.0.0.1:9011")); app.RouteCode(err) != app.RouteHostTaken {
		t.Fatalf("a change of the route that lost, with the host still: %v, want a refusal with the code %s", err, app.RouteHostTaken)
	}

	// The first way out: the route that lost gets another host.
	late.Hosts = []string{"elsewhere.example"}
	if _, err := b.h.App.PutRoute(ctx, late); err != nil {
		t.Fatalf("the route that lost, with another host: %v", err)
	}
	// set is routes as held and loaded say them: sorted.
	set := func(r ...string) string {
		sort.Strings(r)
		return strings.Join(r, " ")
	}
	three := []string{"a-late>http://127.0.0.1:9001", "b-early>http://127.0.0.1:9002", "other>http://127.0.0.1:9003"}
	state("the route that lost got another host", set(three...), set(three...), "")

	// The second way out: the route that won is removed.
	late2, early2 := testRoute("c-late", "http://127.0.0.1:9005"), testRoute("d-early", "http://127.0.0.1:9006")
	early2.Hosts = late2.Hosts
	atOnce(late2, early2)
	state("two more routes with one host",
		set(append([]string{"c-late>http://127.0.0.1:9005", "d-early>http://127.0.0.1:9006"}, three...)...),
		set(append([]string{"d-early>http://127.0.0.1:9006"}, three...)...), "c-late lost c-late.example to d-early")
	a.del(t, "d-early")
	four := set(append([]string{"c-late>http://127.0.0.1:9005"}, three...)...)
	state("the route that won was removed", four, four, "")
}

// A gateway that ran alone joins a group, and one of its routes has a host
// that a route of the group has. The route is handed over, since the group
// has no record of its id, and it loses on every gateway: the record of the
// group's route is earlier. The joining gateway runs the group's route for
// that host from then on. Its other route is taken by all.
func TestJoiningGatewayWithARouteWhoseHostTheGroupHas(t *testing.T) {
	app.Parallel(t)
	nodes := newGroup(t, "web-1", "web-2", "web-3")
	for _, g := range nodes[:2] {
		g.peers = g.peers[:2]
	}
	gws := routeGateways(nodes)
	a, b, c := gws[0], gws[1], gws[2]
	a.start(t)
	a.h.WaitFor("the mesh of web-1 listens", func() bool { return a.h.App.Cluster.Addr() != "" })
	b.start(t)
	inService(t, a.groupNode, b.groupNode)
	a.put(t, "shop", "http://127.0.0.1:9001")
	routesOn(t, gws[:2], "the route of the group before the join", "shop>http://127.0.0.1:9001")

	mine := testRoute("mine", "http://127.0.0.1:9009")
	mine.Hosts = []string{"shop.example"}
	soloRoutes(t, c, mine, testRoute("blog", "http://127.0.0.1:9003"))
	c.start(t)
	inService(t, c.groupNode)
	const held = "blog>http://127.0.0.1:9003 mine>http://127.0.0.1:9009 shop>http://127.0.0.1:9001"
	const loaded = "blog>http://127.0.0.1:9003 shop>http://127.0.0.1:9001"
	routesSettle(t, gws, "a gateway joined with a route whose host the group has: want held ["+held+"], loaded ["+loaded+"]", func(g *routeGateway) bool {
		return g.held() == held && g.loaded() == loaded && conflictsOf(g) == "mine lost shop.example to shop"
	}, "mine")

	// Out of it: the route that came with the gateway is removed.
	b.del(t, "mine")
	routesSettle(t, gws, "the route that lost was removed", func(g *routeGateway) bool {
		return g.held() == loaded && g.loaded() == loaded && conflictsOf(g) == ""
	})
}

// Records of routes keep arriving, each less than the debounce after the
// one before. The load is put off by 150 ms per record and for one second
// at most. (Before, each record put the load off again, and a steady stream
// put it off for as long as it lasted.)
func TestRecordsThatKeepArrivingDoNotPutTheLoadOffForEver(t *testing.T) {
	app.Parallel(t)
	a, b := routePair(t)
	gws := []*routeGateway{a, b}
	a.put(t, "shop", "http://127.0.0.1:9000")
	routesOn(t, gws, "the route before", "shop>http://127.0.0.1:9000")
	_, before := b.loads.Last()
	last, slowest := "", time.Duration(0)
	end := time.Now().Add(3500 * time.Millisecond)
	for i := 0; time.Now().Before(end); i++ {
		at := time.Now()
		last = fmt.Sprintf("http://127.0.0.1:%d", 9001+i%500)
		a.put(t, "shop", last)
		time.Sleep(20 * time.Millisecond)
		slowest = max(slowest, time.Since(at))
	}
	_, after := b.loads.Last()
	if slowest >= 150*time.Millisecond {
		t.Skipf("this machine was too slow for the stream: a change took %s, and a load is due 150 ms after a record anyway", slowest)
	}
	if after-before < 2 {
		t.Fatalf("web-2 took records for 3.5 s without a pause of 150 ms and loaded %d times in that time, want a load every second", after-before)
	}
	routesOn(t, gws, "after the stream", "shop>"+last)
}

// The bounds of a route hold before anything is loaded, and the dashboard
// says what kind of refusal a call met: 400 for a route that does not keep
// its bounds, 409 for a host another route has, 503 for a change that could
// not be made durable. A refused call changes nothing. (Before, a route
// with an upstream of 256 KiB was loaded into Caddy and could never be
// written to the group: review finding 9.)
func TestRouteAPIRefusals(t *testing.T) {
	app.Parallel(t)
	gws := routeGateways(newGroup(t, "web-1"))
	a := gws[0]
	a.start(t)
	inService(t, a.groupNode)
	a.h.Login()
	put := func(r routes.Route) (int, string) {
		code, body := a.h.API("PUT", "/routes/"+r.ID, r)
		var p struct {
			Code string `json:"code"`
		}
		_ = json.Unmarshal(body, &p)
		return code, p.Code
	}
	if code, _ := put(testRoute("shop", "http://127.0.0.1:9001")); code != 200 {
		t.Fatalf("a route: %d", code)
	}
	_, loads := a.loads.Last()
	same := func(what string) {
		t.Helper()
		if got := a.held(); got != "shop>http://127.0.0.1:9001" {
			t.Fatalf("%s: the gateway holds [%s]", what, got)
		}
		if got := a.loaded(); got != "shop>http://127.0.0.1:9001" {
			t.Fatalf("%s: the gateway loaded [%s]", what, got)
		}
	}

	if code, c := put(testRoute("big", "http://"+strings.Repeat("x", 262144))); code != 400 || c != "route_rejected" {
		t.Fatalf("an upstream of 256 KiB: %d %s, want 400 route_rejected", code, c)
	}
	if code, c := put(testRoute("long", "http://"+strings.Repeat("x", 250))); code != 400 || c != "route_rejected" {
		t.Fatalf("an upstream of 257 bytes: %d %s, want 400 route_rejected", code, c)
	}
	if _, n := a.loads.Last(); n != loads {
		t.Fatalf("a route that does not keep its bounds was loaded (%d loads)", n-loads)
	}
	same("after two routes that do not keep their bounds")
	if got := a.loads.Attempts(); got != 1 {
		t.Fatalf("the gateway set out %d times to write a record, want 1", got)
	}

	twin := testRoute("twin", "http://127.0.0.1:9002")
	twin.Hosts = []string{"shop.example"}
	if code, c := put(twin); code != 409 || c != "conflict" {
		t.Fatalf("a route with the host of another: %d %s, want 409 conflict", code, c)
	}
	same("after a route with the host of another")

	a.loads.FailPublish(2)
	if code, c := put(testRoute("blog", "http://127.0.0.1:9003")); code != 503 || c != "route_not_stored" {
		t.Fatalf("a route whose record is not written: %d %s, want 503 route_not_stored", code, c)
	}
	if code, _ := a.h.API("DELETE", "/routes/shop", nil); code != 503 {
		t.Fatalf("a removal whose record is not written: %d, want 503", code)
	}
	same("after two calls whose record was not written")
	if code, _ := a.h.API("DELETE", "/routes/none", nil); code != 404 {
		t.Fatalf("the removal of a route that is not there: %d, want 404", code)
	}
	if code, _ := a.h.API("DELETE", "/routes/shop", nil); code != 204 {
		t.Fatalf("a removal: %d, want 204", code)
	}
	if got := a.held() + "|" + a.record("shop"); got != "|removed" {
		t.Fatalf("after the removal: %s", got)
	}
}

// A single gateway has no record: its durable step is routes.json. A call
// whose file is not written is refused and changes nothing, and a
// routes.json that cannot be read refuses every call instead of passing for
// an empty list.
func TestSingleGatewayRefusesWhatItCannotStore(t *testing.T) {
	app.Parallel(t)
	g := routeGateways(newGroup(t, "web-1"))[0]
	dir := filepath.Join(g.dir, "data")
	// The gateway of g without its group.
	solo := func() *routeGateway {
		return &routeGateway{groupNode: &groupNode{dir: g.dir, name: "alone", h: apptest.New(t, apptest.Options{Dir: g.dir})}, loads: g.loads}
	}
	s := solo()
	ctx := context.Background()
	s.put(t, "shop", "http://127.0.0.1:9001")
	const first = "shop>http://127.0.0.1:9001"

	unblock := blockRoutesFile(t, dir)
	_, err := s.h.App.PutRoute(ctx, testRoute("blog", "http://127.0.0.1:9002"))
	if app.RouteCode(err) != app.RouteNotStored {
		t.Fatalf("a route whose file is not written: %v, want a refusal with the code %s", err, app.RouteNotStored)
	}
	_, err = s.h.App.DeleteRoute(ctx, "shop")
	if app.RouteCode(err) != app.RouteNotStored {
		t.Fatalf("a removal whose file is not written: %v, want a refusal with the code %s", err, app.RouteNotStored)
	}
	if got := s.held() + "|" + s.loaded() + "|" + routesFile(t, s); got != first+"|"+first+"|"+first {
		t.Fatalf("held, loaded and routes.json after two refused calls: %s", got)
	}
	unblock()
	if err := s.h.Stop(); err != nil {
		t.Fatal(err)
	}

	// The file cannot be read: no call passes, and the file is left alone.
	if err := os.WriteFile(filepath.Join(dir, "routes.json"), []byte("[{"), 0o600); err != nil {
		t.Fatal(err)
	}
	s = solo()
	if _, err := s.h.App.PutRoute(ctx, testRoute("blog", "http://127.0.0.1:9002")); app.RouteCode(err) != app.RouteUnreadable {
		t.Fatalf("a route while routes.json cannot be read: %v, want a refusal with the code %s", err, app.RouteUnreadable)
	}
	if _, err := s.h.App.DeleteRoute(ctx, "shop"); app.RouteCode(err) != app.RouteUnreadable {
		t.Fatalf("a removal while routes.json cannot be read: %v, want a refusal with the code %s", err, app.RouteUnreadable)
	}
	look(s)
	if raw, _ := os.ReadFile(filepath.Join(dir, "routes.json")); string(raw) != "[{" {
		t.Fatalf("the file that cannot be read was written: %q", raw)
	}
	// Repaired, it is read without a restart.
	writeRoutesFile(t, s, testRoute("shop", "http://127.0.0.1:9001"))
	s.put(t, "blog", "http://127.0.0.1:9002")
	if got := s.held(); got != "blog>http://127.0.0.1:9002 "+first {
		t.Fatalf("after the repair of routes.json: [%s]", got)
	}
}

// The order in which routes are looked at when two have one host: the
// earlier clock, then the smaller origin, then the id; a route without a
// record comes after every route with one. A route that lost holds no host:
// a third route with another host of it is loaded.
func TestRoutesAreResolvedInTheOrderOfTheirRecords(t *testing.T) {
	r := func(id string, hosts ...string) routes.Route {
		return routes.Route{ID: id, Hosts: hosts, Upstreams: []string{"http://127.0.0.1:1"}}
	}
	for _, tc := range []struct {
		name   string
		all    []routes.Route
		hlc    map[string]uint64
		origin map[string]string
		load   string
		lost   string
	}{
		{"the earlier clock", []routes.Route{r("a", "h"), r("b", "h")}, map[string]uint64{"a": 9, "b": 5}, nil, "b", "a lost h to b"},
		{"the smaller origin at one clock", []routes.Route{r("a", "h"), r("b", "h")}, map[string]uint64{"a": 5, "b": 5}, map[string]string{"a": "n2", "b": "n1"}, "b", "a lost h to b"},
		{"the id at one clock and origin", []routes.Route{r("b", "h"), r("a", "h")}, map[string]uint64{"a": 5, "b": 5}, nil, "a", "b lost h to a"},
		{"a route without a record after one with a record", []routes.Route{r("a", "h"), r("b", "h")}, map[string]uint64{"b": 99}, nil, "b", "a lost h to b"},
		{"two routes without a record, by id", []routes.Route{r("b", "h"), r("a", "h")}, nil, nil, "a", "b lost h to a"},
		{"a route that lost holds no host", []routes.Route{r("x", "h1"), r("y", "h1", "h2"), r("z", "h2")}, map[string]uint64{"x": 1, "y": 2, "z": 3}, nil, "x z", "y lost h1 to x"},
		{"no host shared", []routes.Route{r("a", "h1"), r("b", "h2")}, map[string]uint64{"a": 2, "b": 1}, nil, "b a", ""},
	} {
		load, lost := app.ResolveRoutes(tc.all, tc.hlc, tc.origin)
		var l []string
		for _, c := range lost {
			l = append(l, c.ID+" lost "+c.Host+" to "+c.HeldBy)
		}
		if got := strings.Join(load, " "); got != tc.load || strings.Join(l, "; ") != tc.lost {
			t.Errorf("%s: loaded [%s], not loaded [%s]; want [%s] and [%s]", tc.name, got, strings.Join(l, "; "), tc.load, tc.lost)
		}
	}
}

//go:build !release

package test

import (
	"context"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	contract "github.com/deutschland-schild/schild/contract/cluster"
	"github.com/deutschland-schild/schild/contract/routes"
	"github.com/deutschland-schild/schild/gateway/internal/apptest"
	"github.com/deutschland-schild/schild/gateway/internal/apptest/group_of_gateways"
	"github.com/deutschland-schild/schild/gateway/internal/apptest/reload_bench"
)

// The routes of a group, set on more than one gateway (class routes,
// contracts/cluster.md section 5; client dashboard API: "create or update a
// route and replicate it across the cluster", "delete a route and replicate
// the deletion").
//
// TestGroupSharesRoutes runs a real Caddy, and a process runs one: there
// only one gateway sets a route. The tests here stand one step below: every
// gateway notes the routes it would load instead of loading them
// (core.FakeRouteLoads). The calls of the dashboard (Gateway.PutRoute,
// Gateway.DeleteRoute), the checks, schild.db, the records and the mesh run as
// they are, so two gateways of one process both hold and set routes.

// routeGateway is a gateway of a group that notes its route loads.
type routeGateway struct {
	*group_of_gateways.GroupNode
	loads *RouteLoads
}

// routeGateways names the gateways of a group that is not started yet.
func routeGateways(nodes []*group_of_gateways.GroupNode) []*routeGateway {
	out := make([]*routeGateway, len(nodes))
	for i, g := range nodes {
		out[i] = &routeGateway{GroupNode: g, loads: FakeRouteLoads(filepath.Join(g.Dir, "data"))}
	}
	return out
}

// routePair is two gateways of one group, in step.
func routePair(t *testing.T) (a, b *routeGateway) {
	t.Helper()
	gws := routeGateways(group_of_gateways.NewGroup(t, "web-1", "web-2"))
	a, b = gws[0], gws[1]
	a.Start(t)
	a.H.WaitFor("the mesh of web-1 listens", func() bool { return group_of_gateways.NodeOf(a.H).Addr() != "" })
	b.Start(t)
	group_of_gateways.InService(t, a.GroupNode, b.GroupNode)
	return a, b
}

func (g *routeGateway) put(t *testing.T, id, upstream string) {
	t.Helper()
	if err := apptest.DynamicRoutesOf(g.H.Gateway).Put(context.Background(), reload_bench.TestRoute(id, upstream)); err != nil {
		t.Errorf("%s: put %s: %v", g.Name, id, err)
	}
}

func (g *routeGateway) del(t *testing.T, id string) {
	t.Helper()
	if err := apptest.DynamicRoutesOf(g.H.Gateway).Delete(context.Background(), id); err != nil {
		t.Errorf("%s: delete %s: %v", g.Name, id, err)
	}
}

// held is the routes of a gateway (schild.db), as "id>upstream".
func (g *routeGateway) held() string {
	list, err := apptest.DynamicRoutesOf(g.H.Gateway).List()
	if err != nil {
		return "unreadable: " + err.Error()
	}
	var out []string
	for _, r := range list {
		out = append(out, r.ID+">"+strings.Join(r.Upstreams, ","))
	}
	sort.Strings(out)
	return strings.Join(out, " ")
}

// loaded is the routes of the latest load of a gateway.
func (g *routeGateway) loaded() string {
	s, _ := g.loads.Last()
	return s
}

// record says what the group's record of a route is on a gateway.
func (g *routeGateway) record(id string) string {
	rec, err := group_of_gateways.NodeOf(g.H).Get(contract.ClassRoutes, id)
	switch {
	case err != nil:
		return "unreadable: " + err.Error()
	case rec == nil:
		return "none"
	case rec.Deleted:
		return "removed"
	}
	rt, err := contract.DecodeRoute(rec)
	if err != nil {
		return "invalid"
	}
	return id + ">" + strings.Join(rt.Upstreams, ",")
}

// routesReport says what every gateway holds, loaded and reads as the
// record of the routes ids.
func routesReport(what string, gws []*routeGateway, ids ...string) string {
	for _, g := range gws {
		what += "\n" + g.Name + " holds [" + g.held() + "], loaded [" + g.loaded() + "]"
		for _, id := range ids {
			what += ", record of " + id + ": " + g.record(id)
		}
	}
	return what
}

// routesSettle waits until cond holds on every gateway, three looks in a
// row. The wait is shorter than any repair of a group; a step that holds
// only later did not hold.
//
// One look is not enough: it reads the gateways one after the other, and a
// record put in between two of these readings makes a look pass for a state
// that no moment had (the first gateway read before the record, the second
// after it).
func routesSettle(t *testing.T, gws []*routeGateway, what string, cond func(g *routeGateway) bool, ids ...string) {
	t.Helper()
	all := func() bool {
		for _, g := range gws {
			if !cond(g) {
				return false
			}
		}
		return true
	}
	deadline := time.Now().Add(15 * time.Second)
	for held := 0; held < 3; {
		if all() {
			held++
		} else {
			held = 0
			if !time.Now().Before(deadline) {
				t.Fatal(routesReport(what, gws, ids...))
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// routesOn waits until every gateway holds exactly the routes want and
// loaded exactly them, and looks again for a while: nothing on its way
// takes the step back.
func routesOn(t *testing.T, gws []*routeGateway, what string, want ...string) {
	t.Helper()
	sort.Strings(want)
	w := strings.Join(want, " ")
	is := func(g *routeGateway) bool { return g.held() == w && g.loaded() == w }
	routesSettle(t, gws, what+": want ["+w+"]", is)
	for i := 0; i < 8; i++ {
		time.Sleep(50 * time.Millisecond)
		for _, g := range gws {
			if !is(g) {
				t.Fatal(routesReport(what+", and it did not stay so: want ["+w+"]", gws))
			}
		}
	}
}

// Set, change and remove, each from either gateway: the first route of a
// group, a route of the other gateway next to it, a change and a removal of
// a route the other gateway set, the removal of the last one, and a route
// set after that, from each side.
func TestGroupRoutesAreSetOnEitherGateway(t *testing.T) {
	apptest.Parallel(t)
	a, b := routePair(t)
	gws := []*routeGateway{a, b}

	a.put(t, "shop", "http://127.0.0.1:9001")
	routesOn(t, gws, "the first route of the group", "shop>http://127.0.0.1:9001")
	b.put(t, "blog", "http://127.0.0.1:9002")
	routesOn(t, gws, "a route set on the other gateway", "shop>http://127.0.0.1:9001", "blog>http://127.0.0.1:9002")
	b.put(t, "shop", "http://127.0.0.1:9011")
	routesOn(t, gws, "a route changed on the gateway that did not set it", "shop>http://127.0.0.1:9011", "blog>http://127.0.0.1:9002")
	a.put(t, "shop", "http://127.0.0.1:9021")
	routesOn(t, gws, "a route changed back on the gateway that set it", "shop>http://127.0.0.1:9021", "blog>http://127.0.0.1:9002")

	a.del(t, "blog")
	routesOn(t, gws, "a route removed on the gateway that did not set it", "shop>http://127.0.0.1:9021")
	b.del(t, "shop")
	routesOn(t, gws, "the last route removed")
	for _, g := range gws {
		if got := g.record("shop"); got != "removed" {
			t.Errorf("%s: the record of a removed route is %s, want a removal", g.Name, got)
		}
	}

	b.put(t, "shop", "http://127.0.0.1:9031")
	routesOn(t, gws, "a removed route set again on the gateway that removed it", "shop>http://127.0.0.1:9031")
	a.put(t, "again", "http://127.0.0.1:9004")
	routesOn(t, gws, "a route set after the removal of the last one", "shop>http://127.0.0.1:9031", "again>http://127.0.0.1:9004")
}

// Both gateways set a route in the same moment, many times over: different
// routes all stay, and of two changes of the same route one stands, the same
// on both, and it is the one the record of the group names
// (contracts/cluster.md section 3).
//
// The two calls start together and nothing sets their order: this test
// runs many orders and names none. The orders that broke something are
// forced one by one in TestRouteChangedWhileARecordOfItArrives,
// TestRouteChangedWhileARecordOfItIsPutIn and
// TestTwoRoutesWithOneHostSetOnTwoGateways.
func TestGroupRoutesSetOnBothAtTheSameMoment(t *testing.T) {
	apptest.Parallel(t)
	a, b := routePair(t)
	gws := []*routeGateway{a, b}
	// together runs one call on each gateway at the same moment.
	together := func(onA, onB func()) {
		var wg sync.WaitGroup
		start := make(chan struct{})
		for _, f := range []func(){onA, onB} {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				f()
			}()
		}
		close(start)
		wg.Wait()
	}

	// Different routes: every one stays.
	var want []string
	for i := 0; i < 6; i++ {
		n := string(rune('a' + i))
		together(
			func() { a.put(t, "left-"+n, "http://127.0.0.1:9001") },
			func() { b.put(t, "right-"+n, "http://127.0.0.1:9002") })
		want = append(want, "left-"+n+">http://127.0.0.1:9001", "right-"+n+">http://127.0.0.1:9002")
	}
	routesOn(t, gws, "different routes set on both gateways at the same moment", want...)

	// The same route: one of the two changes stands, on both.
	sort.Strings(want)
	rest := strings.Join(want, " ")
	sameOnBoth := func(what, id string, allowed ...string) {
		t.Helper()
		routesSettle(t, gws, what+": the gateways do not agree, or not with the record of the group",
			func(g *routeGateway) bool {
				if g.held() != a.held() || g.loaded() != g.held() {
					return false
				}
				// What a gateway holds of the route is what the record says.
				rec := g.record(id)
				if rec == "removed" || rec == "none" {
					return !strings.Contains(" "+g.held(), " "+id+">")
				}
				return strings.Contains(" "+g.held()+" ", " "+rec+" ")
			}, id)
		got := a.held()
		for _, w := range allowed {
			all := strings.Fields(rest)
			if w != "" {
				all = append(all, w)
			}
			sort.Strings(all)
			if got == strings.Join(all, " ") {
				return
			}
		}
		t.Fatal(routesReport(what+": the route is neither of the two changes", gws, id))
	}
	for i := 0; i < 12; i++ {
		n := string(rune('0' + i%10))
		upA, upB := "http://127.0.0.1:91"+n+"1", "http://127.0.0.1:92"+n+"2"
		together(
			func() { a.put(t, "shop", upA) },
			func() { b.put(t, "shop", upB) })
		sameOnBoth("the same route changed on both gateways at the same moment", "shop", "shop>"+upA, "shop>"+upB)
	}
	// It stays so.
	held := a.held()
	routesOn(t, gws, "after the changes of the same route", strings.Fields(held)...)

	// A change on one gateway and the removal on the other.
	for i := 0; i < 6; i++ {
		n := string(rune('0' + i))
		a.put(t, "shop", "http://127.0.0.1:9300")
		routesSettle(t, gws, "the route before the round", func(g *routeGateway) bool {
			return strings.Contains(g.held(), "shop>http://127.0.0.1:9300") && g.loaded() == g.held()
		})
		up := "http://127.0.0.1:93" + n + "3"
		if i%2 == 0 {
			together(func() { a.put(t, "shop", up) }, func() { b.del(t, "shop") })
		} else {
			together(func() { a.del(t, "shop") }, func() { b.put(t, "shop", up) })
		}
		sameOnBoth("a route changed on one gateway and removed on the other at the same moment", "shop", "shop>"+up, "")
	}
	held = a.held()
	routesOn(t, gws, "after the changes and removals of the same route", strings.Fields(held)...)
}

// A route is changed on a gateway, and between its load and the write of
// its record the record of the other gateway's change of the same route
// arrives. The record this gateway writes then is the later one and stands
// for the group, so this gateway has to hold its own change too. (It held
// the other gateway's: the record that arrived was put in as it came, after
// the gateway had put its own change in and before it wrote the record.)
//
// The order is forced: web-1 stops right before it writes its record, with
// the lock of its routes held, until the record of web-2 is the state of
// the route in the store of web-1. It waits for the record itself, not for
// a time: awaitTaken returns when the record reached web-1. The test fails
// when that did not happen.
func TestRouteChangedWhileARecordOfItArrives(t *testing.T) {
	apptest.Parallel(t)
	a, b := routePair(t)
	gws := []*routeGateway{a, b}
	a.put(t, "shop", "http://127.0.0.1:9001")
	routesOn(t, gws, "the route before the changes", "shop>http://127.0.0.1:9001")

	var once sync.Once
	arrived := false
	a.loads.BeforePublish(func(id string) {
		once.Do(func() {
			inStore := a.loads.Taken("shop", false)
			b.put(t, "shop", "http://127.0.0.1:9022")
			arrived = awaitTaken(inStore) && a.record("shop") == "shop>http://127.0.0.1:9022"
		})
	})
	a.put(t, "shop", "http://127.0.0.1:9011")
	a.loads.BeforePublish(nil)
	a.loads.OnTake(nil)
	if !arrived {
		t.Fatal("the record of web-2 did not arrive on web-1 before web-1 wrote its own: the order this test is for did not happen")
	}
	for _, g := range gws {
		g := g
		g.H.WaitFor("the record of web-1 is the state on "+g.Name, func() bool { return g.record("shop") == "shop>http://127.0.0.1:9011" })
	}
	routesOn(t, gws, "a route changed on web-1 while the record of web-2's change arrived (the record of the group names web-1's)", "shop>http://127.0.0.1:9011")
}

// The same, one step earlier: the record of web-2 arrives while web-1 loads
// its change, and web-1 puts it in (it does not hold the lock of its routes
// during a load). web-1 then writes its record, which is the later one: its
// change stands on both, and what it loaded last is that change.
func TestRouteChangedWhileARecordOfItIsPutIn(t *testing.T) {
	apptest.Parallel(t)
	a, b := routePair(t)
	gws := []*routeGateway{a, b}
	a.put(t, "shop", "http://127.0.0.1:9001")
	routesOn(t, gws, "the route before the changes", "shop>http://127.0.0.1:9001")

	var once sync.Once
	putIn := false
	a.loads.OnLoad(func() {
		once.Do(func() {
			inView := a.loads.Taken("shop", true)
			b.put(t, "shop", "http://127.0.0.1:9022")
			putIn = awaitTaken(inView) && a.held() == "shop>http://127.0.0.1:9022"
		})
	})
	a.put(t, "shop", "http://127.0.0.1:9011")
	a.loads.OnLoad(nil)
	a.loads.OnTake(nil)
	if !putIn {
		t.Fatal("web-1 did not put in the record of web-2 during its load: the order this test is for did not happen")
	}
	routesOn(t, gws, "a route changed on web-1 while it put in the record of web-2's change", "shop>http://127.0.0.1:9011")
	for _, g := range gws {
		if got := g.record("shop"); got != "shop>http://127.0.0.1:9011" {
			t.Errorf("%s: the record of the route is %s", g.Name, got)
		}
	}
}

// awaitTaken waits for a record that is on its way to a gateway
// (RouteLoads.Taken). The wait ends with the record. The minute only ends a
// test whose record never comes.
func awaitTaken(taken <-chan struct{}) bool {
	select {
	case <-taken:
		return true
	case <-time.After(time.Minute):
		return false
	}
}

// soloRoutes runs the gateway of g alone, without a group, and sets routes
// on it: a single gateway that used the route API before it got a group.
func soloRoutes(t *testing.T, g *routeGateway, set ...routes.Route) {
	t.Helper()
	solo := apptest.New(t, apptest.Options{Dir: g.Dir})
	for _, r := range set {
		if err := apptest.DynamicRoutesOf(solo.Gateway).Put(context.Background(), r); err != nil {
			t.Fatalf("%s alone: put %s: %v", g.Name, r.ID, err)
		}
	}
	if err := solo.Stop(); err != nil {
		t.Fatal(err)
	}
}

// A gateway that ran alone and holds routes forms a new group with a fresh
// gateway: it keeps its routes and the fresh gateway takes them, whichever
// of the two has the lower node id (contracts/cluster.md section 5, class
// routes: a node that enters a group hands over the routes it holds and the
// group does not).
func TestGatewayWithRoutesFormsAGroupWithAFreshGateway(t *testing.T) {
	apptest.Parallel(t)
	for _, tc := range []struct {
		name       string
		freshLower bool
	}{
		{"the fresh gateway has the lower node id", true},
		{"the gateway with the routes has the lower node id", false},
	} {
		gws := routeGateways(group_of_gateways.NewGroup(t, "web-1", "web-2"))
		held, fresh := gws[0], gws[1]
		keys := group_of_gateways.NodeKeys(t, 2)
		if tc.freshLower {
			fresh.WriteNodeKey(t, keys[0])
			held.WriteNodeKey(t, keys[1])
		} else {
			held.WriteNodeKey(t, keys[0])
			fresh.WriteNodeKey(t, keys[1])
		}
		soloRoutes(t, held, reload_bench.TestRoute("shop", "http://127.0.0.1:9001"), reload_bench.TestRoute("blog", "http://127.0.0.1:9002"))

		held.Start(t)
		held.H.WaitFor("the mesh of web-1 listens", func() bool { return group_of_gateways.NodeOf(held.H).Addr() != "" })
		if got := held.held(); got != "blog>http://127.0.0.1:9002 shop>http://127.0.0.1:9001" {
			t.Fatalf("%s: web-1 lost its routes at the start in a group: [%s]", tc.name, got)
		}
		fresh.Start(t)
		if lower := group_of_gateways.NodeOf(fresh.H).ID() < group_of_gateways.NodeOf(held.H).ID(); lower != tc.freshLower {
			t.Fatalf("%s: the node keys were not taken", tc.name)
		}
		group_of_gateways.InService(t, held.GroupNode, fresh.GroupNode)
		want := "blog>http://127.0.0.1:9002 shop>http://127.0.0.1:9001"
		routesSettle(t, gws, tc.name+": the routes of the gateway that ran alone did not reach the fresh gateway",
			func(g *routeGateway) bool {
				// web-1 loads nothing here: its routes did not change.
				return g.held() == want && (g == held || g.loaded() == want)
			})
		// The group works on from there, in both directions.
		fresh.put(t, "shop", "http://127.0.0.1:9011")
		held.del(t, "blog")
		routesOn(t, gws, tc.name+": a change and a removal after the handover", "shop>http://127.0.0.1:9011")
	}
}

// A gateway that ran alone and holds routes joins a group that runs and
// holds routes of its own. Its routes reach the group and the routes of the
// group reach it. A route both hold is the group's: the group was there
// first, as with a setting (section 5, "settings, access, logins").
func TestGatewayWithRoutesJoinsARunningGroup(t *testing.T) {
	apptest.Parallel(t)
	nodes := group_of_gateways.NewGroup(t, "web-1", "web-2", "web-3")
	// The group of two knows nothing of the third.
	for _, g := range nodes[:2] {
		g.Peers = g.Peers[:2]
	}
	gws := routeGateways(nodes)
	a, b, c := gws[0], gws[1], gws[2]
	a.Start(t)
	a.H.WaitFor("the mesh of web-1 listens", func() bool { return group_of_gateways.NodeOf(a.H).Addr() != "" })
	b.Start(t)
	group_of_gateways.InService(t, a.GroupNode, b.GroupNode)
	a.put(t, "shop", "http://127.0.0.1:9001")
	b.put(t, "both", "http://127.0.0.1:9002")
	routesOn(t, gws[:2], "the routes of the group before the join", "shop>http://127.0.0.1:9001", "both>http://127.0.0.1:9002")

	soloRoutes(t, c, reload_bench.TestRoute("blog", "http://127.0.0.1:9003"), reload_bench.TestRoute("both", "http://127.0.0.1:9004"))
	c.Start(t)
	group_of_gateways.InService(t, c.GroupNode)
	routesOn(t, gws, "a gateway with routes joined a running group",
		"shop>http://127.0.0.1:9001", "both>http://127.0.0.1:9002", "blog>http://127.0.0.1:9003")

	// And on from there.
	c.put(t, "shop", "http://127.0.0.1:9011")
	a.del(t, "blog")
	routesOn(t, gws, "a change and a removal after the join", "shop>http://127.0.0.1:9011", "both>http://127.0.0.1:9002")
}

// A gateway that is not in step with its group yet: it holds a route from
// the time it ran alone, and a route is set on it by a call. The call is a
// change made now, and its record is written at once. The route from before
// is handed over only when the gateway is in step: until then it does not
// know what the group holds. Both hold both routes in the end.
func TestRoutesOfAGatewayThatIsNotInStepYet(t *testing.T) {
	apptest.Parallel(t)
	gws := routeGateways(group_of_gateways.NewGroup(t, "web-1", "web-2"))
	a, b := gws[0], gws[1]
	soloRoutes(t, b, reload_bench.TestRoute("old", "http://127.0.0.1:9001"))
	b.Start(t)
	b.H.WaitFor("the mesh of web-2 listens", func() bool { return group_of_gateways.NodeOf(b.H).Addr() != "" })
	b.put(t, "new", "http://127.0.0.1:9002")
	// The look that hands routes over, more than once.
	for i := 0; i < 3; i++ {
		apptest.DynamicRoutesOf(b.H.Gateway).Look()
	}
	if group_of_gateways.NodeOf(b.H).Synced() {
		t.Fatal("web-2 is in step with a group whose other gateway never ran")
	}
	if got := b.record("new"); got != "new>http://127.0.0.1:9002" {
		t.Errorf("the record of a route set before the gateway is in step: %s", got)
	}
	if got := b.record("old"); got != "none" {
		t.Errorf("a gateway that is not in step wrote the record of a route it held from before: %s", got)
	}

	a.Start(t)
	group_of_gateways.InService(t, a.GroupNode, b.GroupNode)
	routesSettle(t, gws, "the routes of a gateway that was not in step did not reach the group",
		func(g *routeGateway) bool {
			want := "new>http://127.0.0.1:9002 old>http://127.0.0.1:9001"
			return g.held() == want && (g == b || g.loaded() == want)
		})
}

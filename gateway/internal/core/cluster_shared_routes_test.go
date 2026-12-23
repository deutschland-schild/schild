//go:build !release

package core_test

import (
	"context"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/deutschland-schild/schild/contract/routes"
	"github.com/deutschland-schild/schild/gateway/internal/apptest"
)

// The routes of the dashboard (class routes: "create or update a route and
// replicate it across the cluster", "delete a route and replicate the
// deletion", client dashboard API): the first route, one more, a change,
// the removal down to the last one and a route set after that, each made on
// one gateway and held by the other.
//
// One direction only: a route is set on a gateway whose Caddy runs, and a
// process runs one Caddy. web-2 takes the routes and keeps them; it cannot
// set one here, and it loads none.
func TestGroupSharesRoutes(t *testing.T) {
	// Not parallel: the harness sets the environment for a Caddyfile.
	nodes := newGroup(t, "web-1", "web-2")
	a, b := nodes[0], nodes[1]
	// Without the delay a gateway of a group waits before it stops.
	noDrain := strings.TrimSuffix(a.clusterJSON(), "}") + `, "drain": {"delay_s": 0, "grace_s": 1}}`
	a.h = apptest.New(t, apptest.Options{Dir: a.dir, Listeners: true, Caddyfile: groupCaddyfile, ModuleSettings: inGroup(noDrain)})
	a.h.WaitFor("the mesh of web-1 listens", func() bool { return nodeOf(a.h).Addr() != "" })
	b.startIngress(t)
	inService(t, nodes...)
	// A reload is refused until the ingress of the start runs.
	a.h.WaitFor("the ingress of web-1 runs", func() bool {
		_, err := a.h.Reload()
		return err == nil
	})
	ctx := context.Background()
	route := func(id, upstream string) routes.Route {
		return routes.Route{ID: id, Hosts: []string{id + ".example"}, Upstreams: []string{upstream}, TLS: routes.TLSOff}
	}
	put := func(r routes.Route) {
		t.Helper()
		if err := a.h.Gateway.PutRoute(ctx, r); err != nil {
			t.Fatalf("put %s: %v", r.ID, err)
		}
	}
	del := func(id string) {
		t.Helper()
		if err := a.h.Gateway.DeleteRoute(ctx, id); err != nil {
			t.Fatalf("delete %s: %v", id, err)
		}
	}
	// held: the routes of a gateway, as "id>upstream".
	held := func(g *groupNode) string {
		list, err := g.h.Gateway.ListRoutes()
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
	both := func(what string, want ...string) {
		t.Helper()
		sort.Strings(want)
		w := strings.Join(want, " ")
		deadline := time.Now().Add(15 * time.Second)
		for !(held(a) == w && held(b) == w) && time.Now().Before(deadline) {
			time.Sleep(25 * time.Millisecond)
		}
		for i := 0; i < 6; i++ { // and it stays so
			if held(a) != w || held(b) != w {
				t.Fatalf("%s: want [%s]\nweb-1 holds [%s]\nweb-2 holds [%s]", what, w, held(a), held(b))
			}
			time.Sleep(50 * time.Millisecond)
		}
	}

	put(route("shop-api", "http://127.0.0.1:9001"))
	both("the first route did not reach the other gateway", "shop-api>http://127.0.0.1:9001")
	put(route("blog", "http://127.0.0.1:9002"))
	both("a second route did not reach the other gateway", "shop-api>http://127.0.0.1:9001", "blog>http://127.0.0.1:9002")
	put(route("shop-api", "http://127.0.0.1:9011"))
	both("the change of a route did not reach the other gateway", "shop-api>http://127.0.0.1:9011", "blog>http://127.0.0.1:9002")

	del("shop-api")
	both("the removal of a route did not reach the other gateway", "blog>http://127.0.0.1:9002")
	del("blog")
	both("the removal of the last route did not reach the other gateway")

	put(route("again", "http://127.0.0.1:9004"))
	both("a route set after the removal did not reach the other gateway", "again>http://127.0.0.1:9004")
}

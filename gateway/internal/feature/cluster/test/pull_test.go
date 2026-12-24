//go:build !release

package test

import (
	"fmt"
	"testing"
	"time"

	"github.com/deutschland-schild/schild/gateway/internal/apptest/group_of_gateways"
	clusterimpl "github.com/deutschland-schild/schild/gateway/internal/feature/cluster/impl"
)

// A group that has nothing to say asks nothing: the nodes ask each other
// for events, incidents and requests when one of them said that it has
// some, and otherwise about twice a minute. Before, each asked each three
// times a second.
func TestIdleGroupAsksAlmostNothing(t *testing.T) {
	// Not parallel: the test counts the questions of an idle group in a window of real time.
	a, b := group_of_gateways.Pair(t)
	a.H.WaitFor("the nodes reach each other", func() bool { return group_of_gateways.NodeOf(a.H).Synced() && group_of_gateways.NodeOf(b.H).Synced() })
	// The first words and the pulls they set off are through.
	time.Sleep(4 * time.Second)
	a0, b0 := group_of_gateways.StateOf(a.H).DataAsks(), group_of_gateways.StateOf(b.H).DataAsks()
	time.Sleep(5 * time.Second)
	da, db := group_of_gateways.StateOf(a.H).DataAsks()-a0, group_of_gateways.StateOf(b.H).DataAsks()-b0
	// Five idle seconds were 15 questions per node before. A safety pull
	// may fall into them: three questions.
	if da > 3 || db > 3 {
		t.Errorf("idle for 5 s, web-1 asked %d times and web-2 %d times; at most 3 each are expected", da, db)
	}

	// What happens is still on the other node within the second.
	const ip = "203.0.113.190"
	start := time.Now()
	a.H.Visit("GET", "/impressum", ip, "", "")
	a.H.Visit("GET", attack, ip, "", "")
	b.H.WaitFor("web-2 holds the requests web-1 served", func() bool { return requestsOf(t, b, ip) == 2 })
	b.H.WaitFor("web-2 holds the events of web-1", func() bool { return eventsOf(t, b, ip) >= 1 })
	if d := time.Since(start); d > 3*time.Second {
		t.Errorf("the requests and events of web-1 took %s to reach web-2", d.Round(10*time.Millisecond))
	}
	if group_of_gateways.StateOf(b.H).DataAsks() == b0+db {
		t.Error("web-2 holds the data of web-1 without having asked for it")
	}
	// And then it is quiet again.
	time.Sleep(4 * time.Second)
	a1, b1 := group_of_gateways.StateOf(a.H).DataAsks(), group_of_gateways.StateOf(b.H).DataAsks()
	time.Sleep(4 * time.Second)
	if da, db := group_of_gateways.StateOf(a.H).DataAsks()-a1, group_of_gateways.StateOf(b.H).DataAsks()-b1; da > 3 || db > 3 {
		t.Errorf("idle again for 4 s, web-1 asked %d times and web-2 %d times", da, db)
	}
}

// A node of the build before this one and a node of this build exchange
// their requests and events in the form the older one speaks, in both
// directions, and nothing is lost or doubled when the older one is
// upgraded (a rolling upgrade).
func TestNodeOfTheBuildBeforeAndThisOneExchangeEverything(t *testing.T) {
	undo := clusterimpl.StartAsBuildBefore()
	a, b := group_of_gateways.Pair(t) // both as the build before
	undo()
	visits := func(g *group_of_gateways.GroupNode, ip string, n int) {
		for i := 0; i < n; i++ {
			g.H.Visit("GET", fmt.Sprintf("/seite/%d", i), ip, "", "")
		}
	}
	holds := func(what string, ip string, n int) {
		t.Helper()
		for _, g := range []*group_of_gateways.GroupNode{a, b} {
			g.H.WaitFor(fmt.Sprintf("%s: %s holds the %d requests of %s", what, g.Name, n, ip), func() bool { return requestsOf(t, g, ip) == n })
		}
	}
	visits(a, "203.0.113.191", 7)
	visits(b, "203.0.113.192", 5)
	holds("both of the build before", "203.0.113.191", 7)
	holds("both of the build before", "203.0.113.192", 5)

	// web-2 is upgraded: it restarts as this build, web-1 stays.
	if err := b.H.Stop(); err != nil {
		t.Fatal(err)
	}
	visits(a, "203.0.113.193", 9) // served while web-2 is down
	b.Start(t)
	visits(a, "203.0.113.194", 6)
	visits(b, "203.0.113.195", 4)
	holds("mixed", "203.0.113.193", 9)
	holds("mixed", "203.0.113.194", 6)
	holds("mixed", "203.0.113.195", 4)
	if resp := b.H.Visit("GET", attack, "203.0.113.196", "", ""); resp.StatusCode == 200 {
		t.Fatal("the attack passed on web-2")
	}
	a.H.WaitFor("mixed: web-1 holds the event of web-2", func() bool { return eventsOf(t, a, "203.0.113.196") >= 1 })

	// web-1 follows.
	if err := a.H.Stop(); err != nil {
		t.Fatal(err)
	}
	visits(b, "203.0.113.197", 8)
	a.Start(t)
	visits(a, "203.0.113.198", 3)
	holds("both of this build", "203.0.113.197", 8)
	holds("both of this build", "203.0.113.198", 3)
	// Nothing arrived twice on the way.
	time.Sleep(2500 * time.Millisecond)
	for ip, n := range map[string]int{"203.0.113.191": 7, "203.0.113.192": 5, "203.0.113.193": 9, "203.0.113.194": 6, "203.0.113.195": 4, "203.0.113.197": 8, "203.0.113.198": 3} {
		for _, g := range []*group_of_gateways.GroupNode{a, b} {
			if got := requestsOf(t, g, ip); got != n {
				t.Errorf("%s holds %d requests of %s, %d were served", g.Name, got, ip, n)
			}
		}
	}
}

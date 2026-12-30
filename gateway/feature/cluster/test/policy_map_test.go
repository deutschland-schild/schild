//go:build !release

package test

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/deutschland-schild/schild/contract/author"
	hc "github.com/deutschland-schild/schild/contract/humancheck"
	clusterimpl "github.com/deutschland-schild/schild/gateway/feature/cluster/internal"
	"github.com/deutschland-schild/schild/gateway/feature/humancheck/humanchecktest"
	"github.com/deutschland-schild/schild/gateway/internal/apptest"
	"github.com/deutschland-schild/schild/gateway/internal/apptest/group_of_gateways"
)

// humanCheckOf says what a node holds of the browser check of a website,
// in the store and in the running state, for the message of a test.
func humanCheckOf(t testing.TB, g *group_of_gateways.GroupNode, website string) string {
	mode := "none"
	if e := apptest.HumanCheckOf(t, g.H.Gateway).Lookup(website); e != nil {
		mode = e.Policy.Mode
	}
	return fmt.Sprintf("%s runs mode %s, stored: %s", g.Name, mode, kvOf(g, humanchecktest.HumanCheckStoreKey))
}

// A gateway that ran alone and holds website policies of the browser check
// keeps them when it forms a new group with a fresh gateway, and the fresh
// gateway takes them, whichever of the two keeps the tasks of the group and
// so hands over the first keys.
//
// The fresh gateway holds the map of the policies as one entry, `["entries"]`
// with the value {}, while the other holds one entry per website,
// `["entries", <website>]`. Put into the value as it was, the empty map of
// the fresh gateway replaced the whole map of the other: its policies were
// gone, without a record, a log line or a copy in cluster.db.
func TestWebsitePoliciesSurviveAFreshNodeInANewGroup(t *testing.T) {
	for _, tc := range []struct {
		name          string
		freshIsKeeper bool
	}{
		{"the fresh node keeps the tasks of the group", true},
		{"the node with the policies keeps the tasks of the group", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// Short, so the handover happens within the test; not parallel,
			// the times are shared by every node of the process. Undone
			// after the nodes stopped: cleanups run last first.
			t.Cleanup(clusterimpl.SetFirstKeysTimes(500*time.Millisecond, 4*time.Second))
			nodes := group_of_gateways.NewGroup(t, "web-1", "web-2")
			held, fresh := nodes[0], nodes[1]
			keys := group_of_gateways.NodeKeys(t, 2)
			if tc.freshIsKeeper {
				fresh.WriteNodeKey(t, keys[0])
				held.WriteNodeKey(t, keys[1])
			} else {
				held.WriteNodeKey(t, keys[0])
				fresh.WriteNodeKey(t, keys[1])
			}
			ctx := context.Background()

			// web-1 ran alone before and switched the browser check on.
			solo := apptest.New(t, apptest.Options{Dir: held.Dir})
			sites := solo.Gateway.Websites().Websites
			if len(sites) == 0 {
				t.Fatal("the test gateway has no website")
			}
			website := sites[0].ID
			if _, err := apptest.HumanCheckOf(t, solo.Gateway).SetPolicy(ctx, website, hc.Policy{Mode: hc.ModeAlways}, author.Dashboard, "admin"); err != nil {
				t.Fatal(err)
			}
			if err := solo.Stop(); err != nil {
				t.Fatal(err)
			}

			held.Start(t)
			held.H.WaitFor("the mesh of web-1 listens", func() bool { return group_of_gateways.NodeOf(held.H).Addr() != "" })
			if e := apptest.HumanCheckOf(t, held.H.Gateway).Lookup(website); e == nil || e.Policy.Mode != hc.ModeAlways {
				t.Fatalf("web-1 lost its policy at the restart: %s", humanCheckOf(t, held, website))
			}
			fresh.Start(t)
			if lower := group_of_gateways.NodeOf(fresh.H).ID() < group_of_gateways.NodeOf(held.H).ID(); lower != tc.freshIsKeeper {
				t.Fatalf("the node keys were not taken: fresh %s, held %s", group_of_gateways.NodeOf(fresh.H).ID(), group_of_gateways.NodeOf(held.H).ID())
			}
			for _, g := range nodes {
				g := g
				g.H.WaitFor(g.Name+" is in service", func() bool { return group_of_gateways.ClusterOf(g.H.Gateway).InService() })
			}
			// The first keys were handed over: both run one set.
			sameKeys := func() bool {
				x, y := apptest.HumanCheckOf(t, held.H.Gateway).Current(), apptest.HumanCheckOf(t, fresh.H.Gateway).Current()
				return x != nil && y != nil && x.Prefix == y.Prefix &&
					string(x.ChallengeKey) == string(y.ChallengeKey) && string(x.ClearanceKey) == string(y.ClearanceKey)
			}
			held.H.WaitFor("both nodes run the same keys of the browser check", sameKeys)

			// And both hold the policy: now, and still after the nodes had
			// the time to hand over every entry and every removal.
			both := func() bool {
				for _, g := range nodes {
					if e := apptest.HumanCheckOf(t, g.H.Gateway).Lookup(website); e == nil || e.Policy.Mode != hc.ModeAlways {
						return false
					}
				}
				return true
			}
			deadline := time.Now().Add(20 * time.Second)
			for !both() && time.Now().Before(deadline) {
				time.Sleep(50 * time.Millisecond)
			}
			if !both() {
				t.Fatalf("the policy of %s did not reach both nodes:\n%s\n%s", website, humanCheckOf(t, held, website), humanCheckOf(t, fresh, website))
			}
			time.Sleep(3 * time.Second)
			if !both() || !sameKeys() {
				t.Fatalf("the policy of %s did not stay on both nodes:\n%s\n%s", website, humanCheckOf(t, held, website), humanCheckOf(t, fresh, website))
			}
			// No record of the empty map is left next to the policy.
			for _, g := range nodes {
				if v, origin := group_of_gateways.StateOf(g.H).SharedEntryRecord(humanchecktest.HumanCheckStoreKey, `["entries"]`); origin != "" {
					t.Errorf("%s holds a record of the whole map (%s) next to the policy of a website", g.Name, v)
				}
			}
		})
	}
}

// The first policy of a group: the empty map leaves as one entry is removed
// and the policy of the website arrives, in one round on the other node.
// The removal of `["entries"]` must not take the new policy with it.
func TestFirstWebsitePolicyOfAGroupReachesTheOtherNode(t *testing.T) {
	t.Cleanup(clusterimpl.SetFirstKeysTimes(500*time.Millisecond, 4*time.Second))
	a, b := group_of_gateways.Pair(t)
	for _, g := range []*group_of_gateways.GroupNode{a, b} {
		g := g
		g.H.WaitFor(g.Name+" is in service", func() bool { return group_of_gateways.ClusterOf(g.H.Gateway).InService() })
	}
	// The group holds the empty map, as a new group does.
	b.H.WaitFor("the group holds the empty map of the policies", func() bool {
		for _, g := range []*group_of_gateways.GroupNode{a, b} {
			if v, _ := group_of_gateways.StateOf(g.H).SharedEntryRecord(humanchecktest.HumanCheckStoreKey, `["entries"]`); v != "{}" {
				return false
			}
		}
		return true
	})
	website := a.H.Gateway.Websites().Websites[0].ID
	if _, err := apptest.HumanCheckOf(t, a.H.Gateway).SetPolicy(context.Background(), website, hc.Policy{Mode: hc.ModeAlways}, author.Dashboard, "admin"); err != nil {
		t.Fatal(err)
	}
	both := func() bool {
		for _, g := range []*group_of_gateways.GroupNode{a, b} {
			if e := apptest.HumanCheckOf(t, g.H.Gateway).Lookup(website); e == nil || e.Policy.Mode != hc.ModeAlways {
				return false
			}
		}
		return true
	}
	deadline := time.Now().Add(20 * time.Second)
	for !both() && time.Now().Before(deadline) {
		time.Sleep(50 * time.Millisecond)
	}
	if !both() {
		t.Fatalf("the first policy did not reach both nodes:\n%s\n%s", humanCheckOf(t, a, website), humanCheckOf(t, b, website))
	}
	time.Sleep(2 * time.Second)
	if !both() {
		t.Fatalf("the first policy did not stay on both nodes:\n%s\n%s", humanCheckOf(t, a, website), humanCheckOf(t, b, website))
	}
}

// The last policy of a group is removed on one node: the other node holds
// none afterwards, both hold the same records of the map, and a policy set
// after that on the other node reaches the first one again. The empty map
// that comes back as one entry must not stand against the removal.
func TestLastWebsitePolicyOfAGroupIsRemovedOnTheOtherNode(t *testing.T) {
	t.Cleanup(clusterimpl.SetFirstKeysTimes(500*time.Millisecond, 4*time.Second))
	a, b := group_of_gateways.Pair(t)
	nodes := []*group_of_gateways.GroupNode{a, b}
	for _, g := range nodes {
		g := g
		g.H.WaitFor(g.Name+" is in service", func() bool { return group_of_gateways.ClusterOf(g.H.Gateway).InService() })
	}
	ctx := context.Background()
	website := a.H.Gateway.Websites().Websites[0].ID
	held := func(want bool) func() bool {
		return func() bool {
			for _, g := range nodes {
				e := apptest.HumanCheckOf(t, g.H.Gateway).Lookup(website)
				if (e != nil && e.Policy.Mode == hc.ModeAlways) != want {
					return false
				}
			}
			return true
		}
	}
	settle := func(what string, cond func() bool) {
		t.Helper()
		deadline := time.Now().Add(20 * time.Second)
		for !cond() && time.Now().Before(deadline) {
			time.Sleep(50 * time.Millisecond)
		}
		if !cond() {
			t.Fatalf("%s:\n%s\n%s", what, humanCheckOf(t, a, website), humanCheckOf(t, b, website))
		}
		time.Sleep(2 * time.Second)
		if !cond() {
			t.Fatalf("%s, and it did not stay so:\n%s\n%s", what, humanCheckOf(t, a, website), humanCheckOf(t, b, website))
		}
	}
	if _, err := apptest.HumanCheckOf(t, a.H.Gateway).SetPolicy(ctx, website, hc.Policy{Mode: hc.ModeAlways}, author.Dashboard, "admin"); err != nil {
		t.Fatal(err)
	}
	settle("the policy did not reach both nodes", held(true))

	if err := apptest.HumanCheckOf(t, a.H.Gateway).RemovePolicy(ctx, website); err != nil {
		t.Fatal(err)
	}
	settle("the removal of the last policy did not reach both nodes", held(false))
	// Both hold the same record of the map, whichever it is.
	va, _ := group_of_gateways.StateOf(a.H).SharedEntryRecord(humanchecktest.HumanCheckStoreKey, `["entries"]`)
	vb, _ := group_of_gateways.StateOf(b.H).SharedEntryRecord(humanchecktest.HumanCheckStoreKey, `["entries"]`)
	if va != vb {
		t.Errorf("the nodes hold different records of the empty map: web-1 %q, web-2 %q\n%s\n%s", va, vb, humanCheckOf(t, a, website), humanCheckOf(t, b, website))
	}

	// The other node sets a policy after that.
	if _, err := apptest.HumanCheckOf(t, b.H.Gateway).SetPolicy(ctx, website, hc.Policy{Mode: hc.ModeAlways}, author.Dashboard, "admin"); err != nil {
		t.Fatal(err)
	}
	settle("a policy set after the removal did not reach both nodes", held(true))
}

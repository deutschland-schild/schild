//go:build !release

package test

import (
	"slices"
	"strings"
	"testing"
	"time"

	contract "github.com/deutschland-schild/schild/contract/cluster"
	"github.com/deutschland-schild/schild/contract/decisions"
	"github.com/deutschland-schild/schild/gateway/internal/apptest"
	"github.com/deutschland-schild/schild/gateway/internal/apptest/group_of_gateways"
)

// contracts/cluster.md, lifts: a release covers the blocks of the client
// from before it. Two nodes block one client at the same moment; a person
// releases the client on one node before that node has the record of the
// other block. The record comes after the release: the node lifts that
// block too, and the client is blocked on no node. A block set after the
// release is a new decision and stands.
func TestReleaseCoversABlockOfBeforeThatComesLater(t *testing.T) {
	apptest.Parallel(t)
	a, b := group_of_gateways.Pair(t)
	a.H.Login()
	group_of_gateways.InService(t, a, b)
	const ip = "203.0.113.91"
	x, y, z := decisions.IncidentOfRecord("CVRS-AAA2"), decisions.IncidentOfRecord("CVRS-AAA3"), decisions.IncidentOfRecord("CVRS-AAA4")
	// web-2 blocks and does not hand its block to the group yet.
	apptest.BehaviourOf(b.H.Gateway).SetGroupBlocksMax(0)
	b.Block(ip, y, 15*time.Minute)
	a.Block(ip, x, 15*time.Minute)
	b.H.WaitFor("web-2 holds the block of web-1 and runs its own", func() bool {
		return holds(t, b, contract.ClassIncidentBlocks, x.String()) && apptest.BehaviourOf(b.H.Gateway).BlockHeld(x) && b.Blocked(ip) == y
	})
	if ids := recordIDs(t, a, contract.ClassIncidentBlocks); slices.Contains(ids, y.String()) {
		t.Fatalf("web-1 holds the block of web-2 already (%v): the test cannot show a record that comes after the release", ids)
	}
	time.Sleep(1100 * time.Millisecond) // a person releases seconds after the blocks began; since is in whole seconds
	a.Release(t, ip)
	a.H.WaitFor("web-1 ended the block it held", func() bool { return a.Blocked(ip).IsZero() })
	// Now the record of the other block reaches web-1.
	apptest.BehaviourOf(b.H.Gateway).SetGroupBlocksMax(20000)
	for _, g := range []*group_of_gateways.GroupNode{a, b} {
		g := g
		g.H.WaitFor(g.Name+" holds the lift of the block that came after the release and serves the client", func() bool {
			return holds(t, g, contract.ClassLifts, x.String(), y.String()) && g.Blocked(ip).IsZero()
		})
	}
	for _, g := range []*group_of_gateways.GroupNode{a, b} {
		if ids := recordIDs(t, g, contract.ClassIncidentBlocks); len(ids) != 0 {
			t.Errorf("%s still holds the block records %v", g.Name, ids)
		}
	}
	// The lift the node wrote by itself is in the audit log as its own.
	a.H.WaitFor("the audit log of web-1 names the lift", func() bool {
		code, body := a.H.API("GET", "/audit?incident="+y.String(), nil)
		return code == 200 && strings.Contains(string(body), "system:release")
	})

	// A block set after the release stands, on both nodes.
	time.Sleep(1100 * time.Millisecond) // since is in whole seconds
	b.Block(ip, z, 15*time.Minute)
	a.H.WaitFor("web-1 runs the block set after the release", func() bool {
		return holds(t, a, contract.ClassIncidentBlocks, z.String()) && apptest.BehaviourOf(a.H.Gateway).BlockHeld(z) && a.Blocked(ip) == z
	})
	time.Sleep(2 * time.Second)
	for _, g := range []*group_of_gateways.GroupNode{a, b} {
		if got := g.Blocked(ip); got != z || slices.Contains(recordIDs(t, g, contract.ClassLifts), z.String()) {
			t.Errorf("%s runs %q and holds the lifts %v, want the block %q set after the release and no lift of it", g.Name, got, recordIDs(t, g, contract.ClassLifts), z)
		}
	}
}

// The lift of an agent names one incident and covers no other block: a block
// of the same client whose record comes later runs.
func TestLiftOfAnAgentCoversNoBlockThatComesLater(t *testing.T) {
	apptest.Parallel(t)
	a, b := group_of_gateways.Pair(t)
	group_of_gateways.InService(t, a, b)
	const ip = "203.0.113.92"
	x, y := decisions.IncidentOfRecord("CVRS-AAB2"), decisions.IncidentOfRecord("CVRS-AAB3")
	apptest.BehaviourOf(b.H.Gateway).SetGroupBlocksMax(0)
	b.Block(ip, y, 15*time.Minute)
	a.Block(ip, x, 15*time.Minute)
	b.H.WaitFor("web-2 holds the block of web-1 and runs its own", func() bool {
		return holds(t, b, contract.ClassIncidentBlocks, x.String()) && apptest.BehaviourOf(b.H.Gateway).BlockHeld(x) && b.Blocked(ip) == y
	})
	time.Sleep(1100 * time.Millisecond)
	a.AgentLift(t, x, ip)
	a.H.WaitFor("web-1 ended the block the agent lifted", func() bool { return a.Blocked(ip).IsZero() })
	apptest.BehaviourOf(b.H.Gateway).SetGroupBlocksMax(20000)
	a.H.WaitFor("web-1 runs the block of web-2", func() bool {
		return holds(t, a, contract.ClassIncidentBlocks, y.String()) && apptest.BehaviourOf(a.H.Gateway).BlockHeld(y) && a.Blocked(ip) == y
	})
	time.Sleep(2 * time.Second)
	for _, g := range []*group_of_gateways.GroupNode{a, b} {
		if got := g.Blocked(ip); got != y || slices.Contains(recordIDs(t, g, contract.ClassLifts), y.String()) {
			t.Errorf("%s runs %q and holds the lifts %v, want the block %q and no lift of it", g.Name, got, recordIDs(t, g, contract.ClassLifts), y)
		}
	}
}

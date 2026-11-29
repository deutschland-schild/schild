//go:build !release

package app_test

import (
	"slices"
	"strings"
	"testing"
	"time"

	contract "github.com/deutschland-schild/schild/contract/cluster"
	"github.com/deutschland-schild/schild/gateway/internal/app"
)

// contracts/cluster.md, lifts: a release covers the blocks of the client
// from before it. Two nodes block one client at the same moment; a person
// releases the client on one node before that node has the record of the
// other block. The record comes after the release: the node lifts that
// block too, and the client is blocked on no node. A block set after the
// release is a new decision and stands.
func TestReleaseCoversABlockOfBeforeThatComesLater(t *testing.T) {
	app.Parallel(t)
	a, b := pair(t)
	a.h.Login()
	inService(t, a, b)
	const ip, x, y, z = "203.0.113.91", "CVRS-AAA2", "CVRS-AAA3", "CVRS-AAA4"
	// web-2 blocks and does not hand its block to the group yet.
	b.h.App.SetGroupBlocksMax(0)
	b.block(ip, y, 15*time.Minute)
	a.block(ip, x, 15*time.Minute)
	b.h.WaitFor("web-2 holds the block of web-1 and runs its own", func() bool {
		return holds(t, b, contract.ClassIncidentBlocks, x) && b.h.App.Dashboard.BlockHeld(x) && b.blocked(ip) == y
	})
	if ids := recordIDs(t, a, contract.ClassIncidentBlocks); slices.Contains(ids, y) {
		t.Fatalf("web-1 holds the block of web-2 already (%v): the test cannot show a record that comes after the release", ids)
	}
	time.Sleep(1100 * time.Millisecond) // a person releases seconds after the blocks began; since is in whole seconds
	a.release(t, ip)
	a.h.WaitFor("web-1 ended the block it held", func() bool { return a.blocked(ip) == "" })
	// Now the record of the other block reaches web-1.
	b.h.App.SetGroupBlocksMax(20000)
	for _, g := range []*groupNode{a, b} {
		g := g
		g.h.WaitFor(g.name+" holds the lift of the block that came after the release and serves the client", func() bool {
			return holds(t, g, contract.ClassLifts, x, y) && g.blocked(ip) == ""
		})
	}
	for _, g := range []*groupNode{a, b} {
		if ids := recordIDs(t, g, contract.ClassIncidentBlocks); len(ids) != 0 {
			t.Errorf("%s still holds the block records %v", g.name, ids)
		}
	}
	// The lift the node wrote by itself is in the audit log as its own.
	a.h.WaitFor("the audit log of web-1 names the lift", func() bool {
		code, body := a.h.API("GET", "/audit?incident="+y, nil)
		return code == 200 && strings.Contains(string(body), "system:release")
	})

	// A block set after the release stands, on both nodes.
	time.Sleep(1100 * time.Millisecond) // since is in whole seconds
	b.block(ip, z, 15*time.Minute)
	a.h.WaitFor("web-1 runs the block set after the release", func() bool {
		return holds(t, a, contract.ClassIncidentBlocks, z) && a.h.App.Dashboard.BlockHeld(z) && a.blocked(ip) == z
	})
	time.Sleep(2 * time.Second)
	for _, g := range []*groupNode{a, b} {
		if got := g.blocked(ip); got != z || slices.Contains(recordIDs(t, g, contract.ClassLifts), z) {
			t.Errorf("%s runs %q and holds the lifts %v, want the block %q set after the release and no lift of it", g.name, got, recordIDs(t, g, contract.ClassLifts), z)
		}
	}
}

// The lift of an agent names one incident and covers no other block: a block
// of the same client whose record comes later runs.
func TestLiftOfAnAgentCoversNoBlockThatComesLater(t *testing.T) {
	app.Parallel(t)
	a, b := pair(t)
	inService(t, a, b)
	const ip, x, y = "203.0.113.92", "CVRS-AAB2", "CVRS-AAB3"
	b.h.App.SetGroupBlocksMax(0)
	b.block(ip, y, 15*time.Minute)
	a.block(ip, x, 15*time.Minute)
	b.h.WaitFor("web-2 holds the block of web-1 and runs its own", func() bool {
		return holds(t, b, contract.ClassIncidentBlocks, x) && b.h.App.Dashboard.BlockHeld(x) && b.blocked(ip) == y
	})
	time.Sleep(1100 * time.Millisecond)
	a.agentLift(t, x, ip)
	a.h.WaitFor("web-1 ended the block the agent lifted", func() bool { return a.blocked(ip) == "" })
	b.h.App.SetGroupBlocksMax(20000)
	a.h.WaitFor("web-1 runs the block of web-2", func() bool {
		return holds(t, a, contract.ClassIncidentBlocks, y) && a.h.App.Dashboard.BlockHeld(y) && a.blocked(ip) == y
	})
	time.Sleep(2 * time.Second)
	for _, g := range []*groupNode{a, b} {
		if got := g.blocked(ip); got != y || slices.Contains(recordIDs(t, g, contract.ClassLifts), y) {
			t.Errorf("%s runs %q and holds the lifts %v, want the block %q and no lift of it", g.name, got, recordIDs(t, g, contract.ClassLifts), y)
		}
	}
}

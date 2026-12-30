//go:build !release

package test

import (
	"context"
	"testing"
	"time"

	"github.com/deutschland-schild/schild/contract/author"
	contract "github.com/deutschland-schild/schild/contract/cluster"
	hc "github.com/deutschland-schild/schild/contract/humancheck"
	clusterimpl "github.com/deutschland-schild/schild/gateway/feature/cluster/internal"
	"github.com/deutschland-schild/schild/gateway/feature/humancheck/humanchecktest"
	"github.com/deutschland-schild/schild/gateway/internal/apptest"
	"github.com/deutschland-schild/schild/gateway/internal/apptest/group_of_gateways"
)

// The group holds a record of the empty map of website policies next to a
// policy, as it does after a gateway without policies handed its map over.
// The last policy is removed, and the other gateway takes the removal alone:
// it has to look the record of the map up to end with the empty map. That
// lookup fails once. The removal waits for the next round; the gateway does
// not end without a map until the repair, 30 s later.
func TestRemovalOfTheLastPolicyWaitsForTheRecordOfTheMap(t *testing.T) {
	t.Cleanup(clusterimpl.SetFirstKeysTimes(500*time.Millisecond, 4*time.Second))
	a, b := group_of_gateways.Pair(t)
	nodes := []*group_of_gateways.GroupNode{a, b}
	group_of_gateways.InService(t, a, b)
	ctx := context.Background()
	const entries = `["entries"]`
	website := a.H.Gateway.Websites().Websites[0].ID
	if _, err := apptest.HumanCheckOf(t, a.H.Gateway).SetPolicy(ctx, website, hc.Policy{Mode: hc.ModeAlways}, author.Dashboard, "admin"); err != nil {
		t.Fatal(err)
	}
	onBoth(t, nodes, humanchecktest.HumanCheckStoreKey, "the policy is not on both gateways", func(g *group_of_gateways.GroupNode) bool {
		e := apptest.HumanCheckOf(t, g.H.Gateway).Lookup(website)
		return e != nil && e.Policy.Mode == hc.ModeAlways
	})
	// Both gateways said that the map is no entry of its own any more.
	onBoth(t, nodes, humanchecktest.HumanCheckStoreKey, "a record of the whole map is left next to the policy", func(g *group_of_gateways.GroupNode) bool {
		_, origin := group_of_gateways.StateOf(g.H).SharedEntryRecord(humanchecktest.HumanCheckStoreKey, entries)
		return origin == "" && group_of_gateways.StateOf(g.H).SharedWork("settings/"+humanchecktest.HumanCheckStoreKey) == 0
	})
	// The record of the empty map, of a gateway that held no policy.
	if _, err := group_of_gateways.NodeOf(a.H).Publish(contract.ClassSettings, contract.EntryID(humanchecktest.HumanCheckStoreKey, entries), contract.NewValue(entries, []byte(`{}`), a.Name), false, time.Time{}); err != nil {
		t.Fatal(err)
	}
	// web-2 took it, and it said nothing there: web-2 holds a policy.
	b.H.WaitFor("web-2 took the record of the empty map", func() bool {
		v, _ := group_of_gateways.StateOf(b.H).SharedEntryRecord(humanchecktest.HumanCheckStoreKey, entries)
		return v == "{}" && group_of_gateways.StateOf(b.H).SharedWork("settings/"+humanchecktest.HumanCheckStoreKey) == 0
	})
	if e := apptest.HumanCheckOf(t, b.H.Gateway).Lookup(website); e == nil {
		t.Fatalf("the empty map replaced the policy of web-2: %s", humanCheckOf(t, b, website))
	}

	failed := group_of_gateways.StateOf(b.H).FailEntryLookups("settings/"+humanchecktest.HumanCheckStoreKey, entries, 1)
	if err := apptest.HumanCheckOf(t, a.H.Gateway).RemovePolicy(ctx, website); err != nil {
		t.Fatal(err)
	}
	sameStored(t, nodes, humanchecktest.HumanCheckStoreKey, "after the removal of the last policy")
	if n := failed(); n != 1 {
		t.Fatalf("the lookup of the record of the map failed %d times, not once: the test did not reach the round it is about", n)
	}
	for _, g := range nodes {
		if e := apptest.HumanCheckOf(t, g.H.Gateway).Lookup(website); e != nil {
			t.Errorf("%s still runs the policy: %s", g.Name, humanCheckOf(t, g, website))
		}
	}
	if n := group_of_gateways.StateOf(b.H).StateRepairs(); n != 0 {
		t.Errorf("web-2 needed %d repairs", n)
	}
}

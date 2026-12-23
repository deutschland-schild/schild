//go:build !release

package core_test

import (
	"context"
	"testing"
	"time"

	contract "github.com/deutschland-schild/schild/contract/cluster"
	hc "github.com/deutschland-schild/schild/contract/humancheck"
	clusterimpl "github.com/deutschland-schild/schild/gateway/internal/feature/cluster/impl"
	humancheck "github.com/deutschland-schild/schild/gateway/internal/feature/humancheck/impl"
)

// The group holds a record of the empty map of website policies next to a
// policy, as it does after a gateway without policies handed its map over.
// The last policy is removed, and the other gateway takes the removal alone:
// it has to look the record of the map up to end with the empty map. That
// lookup fails once. The removal waits for the next round; the gateway does
// not end without a map until the repair, 30 s later.
func TestRemovalOfTheLastPolicyWaitsForTheRecordOfTheMap(t *testing.T) {
	t.Cleanup(clusterimpl.SetFirstKeysTimes(500*time.Millisecond, 4*time.Second))
	a, b := pair(t)
	nodes := []*groupNode{a, b}
	inService(t, a, b)
	ctx := context.Background()
	const entries = `["entries"]`
	website := a.h.Gateway.Sites.View().Websites()[0].ID
	if _, err := humanCheck(t, a.h.Gateway).SetPolicy(ctx, website, hc.Policy{Mode: hc.ModeAlways}, "dashboard", "admin"); err != nil {
		t.Fatal(err)
	}
	onBoth(t, nodes, humancheck.StoreKey, "the policy is not on both gateways", func(g *groupNode) bool {
		e := humanCheck(t, g.h.Gateway).Lookup(website)
		return e != nil && e.Policy.Mode == hc.ModeAlways
	})
	// Both gateways said that the map is no entry of its own any more.
	onBoth(t, nodes, humancheck.StoreKey, "a record of the whole map is left next to the policy", func(g *groupNode) bool {
		_, origin := stateOf(g.h).SharedEntryRecord(humancheck.StoreKey, entries)
		return origin == "" && stateOf(g.h).SharedWork("settings/"+humancheck.StoreKey) == 0
	})
	// The record of the empty map, of a gateway that held no policy.
	if _, err := nodeOf(a.h).Publish(contract.ClassSettings, contract.EntryID(humancheck.StoreKey, entries), contract.NewValue(entries, []byte(`{}`), a.name), false, time.Time{}); err != nil {
		t.Fatal(err)
	}
	// web-2 took it, and it said nothing there: web-2 holds a policy.
	b.h.WaitFor("web-2 took the record of the empty map", func() bool {
		v, _ := stateOf(b.h).SharedEntryRecord(humancheck.StoreKey, entries)
		return v == "{}" && stateOf(b.h).SharedWork("settings/"+humancheck.StoreKey) == 0
	})
	if e := humanCheck(t, b.h.Gateway).Lookup(website); e == nil {
		t.Fatalf("the empty map replaced the policy of web-2: %s", humanCheckOf(t, b, website))
	}

	failed := stateOf(b.h).FailEntryLookups("settings/"+humancheck.StoreKey, entries, 1)
	if err := humanCheck(t, a.h.Gateway).RemovePolicy(ctx, website); err != nil {
		t.Fatal(err)
	}
	sameStored(t, nodes, humancheck.StoreKey, "after the removal of the last policy")
	if n := failed(); n != 1 {
		t.Fatalf("the lookup of the record of the map failed %d times, not once: the test did not reach the round it is about", n)
	}
	for _, g := range nodes {
		if e := humanCheck(t, g.h.Gateway).Lookup(website); e != nil {
			t.Errorf("%s still runs the policy: %s", g.name, humanCheckOf(t, g, website))
		}
	}
	if n := stateOf(b.h).StateRepairs(); n != 0 {
		t.Errorf("web-2 needed %d repairs", n)
	}
}

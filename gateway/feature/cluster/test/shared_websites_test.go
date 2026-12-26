//go:build !release

package test

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/deutschland-schild/schild/contract/access"
	"github.com/deutschland-schild/schild/contract/author"
	cc "github.com/deutschland-schild/schild/contract/crawlers"
	hc "github.com/deutschland-schild/schild/contract/humancheck"
	accesslock_contract "github.com/deutschland-schild/schild/gateway/feature/accesslock"
	"github.com/deutschland-schild/schild/gateway/feature/accesslock/accesslocktest"
	clusterimpl "github.com/deutschland-schild/schild/gateway/feature/cluster/internal"
	crawlers_contract "github.com/deutschland-schild/schild/gateway/feature/crawlers"
	"github.com/deutschland-schild/schild/gateway/feature/crawlers/crawlerstest"
	"github.com/deutschland-schild/schild/gateway/feature/humancheck/humanchecktest"
	"github.com/deutschland-schild/schild/gateway/internal/apptest"
	"github.com/deutschland-schild/schild/gateway/internal/apptest/group_of_gateways"
)

// Two gateways set the policies of two different websites at the same
// moment, in each of the three maps of website policies (crawler policies,
// protections, browser check): the policy of a website is an entry of its
// own, so both stay, on both gateways. They are the first policies of the
// group. Then the same with a removal on one side: one gateway removes the
// policy of its website while the other sets one for a third website, and
// the last two policies are removed on two gateways at once.
func TestGroupKeepsPoliciesOfTwoWebsitesSetAtTheSameMoment(t *testing.T) {
	// Not parallel: the times of the first keys are shared by every node of
	// the process, and three websites need a Caddyfile.
	t.Cleanup(clusterimpl.SetFirstKeysTimes(500*time.Millisecond, 4*time.Second))
	a, b := websitesPair(t)
	nodes := []*group_of_gateways.GroupNode{a, b}
	ctx := context.Background()
	pw := "korrekt-pferd-batterie"
	// The first keys of the browser check are handed over: from here a
	// policy leaves at once.
	sameStored(t, nodes, humanchecktest.HumanCheckStoreKey, "after the first keys")

	set := func(g *group_of_gateways.GroupNode, website string) {
		t.Helper()
		if _, err := apptest.CrawlersOf(t, g.H.Gateway).SetPolicy(ctx, website, cc.Input{Categories: map[string]string{"ai_training": cc.Block}}.Next, crawlers_contract.PolicyChange{Actor: author.Dashboard}); err != nil {
			t.Fatal(err)
		}
		if _, err := apptest.AccessLockOf(t, g.H.Gateway).SetAccess(ctx, website, accesslock_contract.AccessLockChange{Protection: access.Protection{Scope: access.ScopeSite}, Password: &pw, Actor: author.Dashboard}); err != nil {
			t.Fatal(err)
		}
		if _, err := apptest.HumanCheckOf(t, g.H.Gateway).SetPolicy(ctx, website, hc.Policy{Mode: hc.ModeAlways}, author.Dashboard, "admin"); err != nil {
			t.Fatal(err)
		}
	}
	// remove takes the protection and the browser check of a website away;
	// a crawler policy has no removal.
	remove := func(g *group_of_gateways.GroupNode, website string) {
		t.Helper()
		if ok, err := apptest.AccessLockOf(t, g.H.Gateway).RemoveAccess(ctx, website, author.Dashboard, "admin"); err != nil || !ok {
			t.Fatalf("remove the protection of %s: %v %v", website, ok, err)
		}
		if err := apptest.HumanCheckOf(t, g.H.Gateway).RemovePolicy(ctx, website); err != nil {
			t.Fatal(err)
		}
	}
	// held names the websites a gateway holds a policy for, per map.
	held := func(g *group_of_gateways.GroupNode) string {
		var c, p, h []string
		for w, e := range apptest.CrawlersOf(t, g.H.Gateway).CurrentPolicies().Entries {
			if len(e.Policy.Categories) > 0 {
				c = append(c, w)
			}
		}
		for w := range apptest.AccessLockOf(t, g.H.Gateway).Current().Entries {
			p = append(p, w)
		}
		for w := range apptest.HumanCheckOf(t, g.H.Gateway).Current().Entries {
			h = append(h, w)
		}
		sort.Strings(c)
		sort.Strings(p)
		sort.Strings(h)
		return fmt.Sprintf("crawlers [%s] protections [%s] browser check [%s]", strings.Join(c, " "), strings.Join(p, " "), strings.Join(h, " "))
	}
	check := func(what, crawlerSites, sites string) {
		t.Helper()
		want := fmt.Sprintf("crawlers [%s] protections [%s] browser check [%s]", crawlerSites, sites, sites)
		cond := func(g *group_of_gateways.GroupNode) bool { return held(g) == want }
		deadline := time.Now().Add(15 * time.Second)
		for !(cond(a) && cond(b)) && time.Now().Before(deadline) {
			time.Sleep(25 * time.Millisecond)
		}
		for i := 0; i < 20; i++ { // and it stays so
			if !(cond(a) && cond(b)) {
				t.Fatalf("%s: want %s\nweb-1 holds %s\nweb-2 holds %s", what, want, held(a), held(b))
			}
			time.Sleep(50 * time.Millisecond)
		}
		for _, key := range []string{crawlerstest.CrawlerPoliciesStoreKey, accesslocktest.AccessLocksStoreKey, humanchecktest.HumanCheckStoreKey} {
			sameStored(t, nodes, key, "("+what+")")
		}
	}

	set(a, "a.example")
	set(b, "b.example")
	check("the first policies of a group, set for two websites at the same moment", "a.example b.example", "a.example b.example")

	remove(a, "a.example")
	set(b, "c.example")
	check("a removal on one gateway and a new policy on the other at the same moment", "a.example b.example c.example", "b.example c.example")

	remove(a, "b.example")
	remove(b, "c.example")
	check("the last two policies, removed on two gateways at the same moment", "a.example b.example c.example", "")

	set(b, "a.example")
	check("a policy set after the last ones were removed", "a.example b.example c.example", "a.example")
}

// A gateway publishes an entry when the entry changed on it (section 5),
// and no other one. A value is written in two forms: by the code that owns
// it, with the fields of an entry in the order of its Go type, and by the
// sync, which puts the entries of other gateways in and writes the fields
// in the order of the alphabet. Neither is a change of an entry.
//
// Before, an entry counted as changed when its bytes had changed: after
// every change of one entry, on the gateway that made it and on the one
// that took it, the other entries of the value were published again, each
// as a new record with a new clock. Such a record stood against whatever
// another gateway did with the entry at the same moment, a removal
// included (TestGroupKeepsPoliciesOfTwoWebsitesSetAtTheSameMoment).
func TestGroupNodePublishesOnlyTheEntryItChanged(t *testing.T) {
	apptest.Parallel(t)
	a, b := group_of_gateways.Pair(t)
	nodes := []*group_of_gateways.GroupNode{a, b}
	group_of_gateways.InService(t, nodes...)
	ctx := context.Background()
	website := a.H.Gateway.Websites().Websites[0].ID
	pw := "korrekt-pferd-batterie"
	if _, err := apptest.AccessLockOf(t, a.H.Gateway).SetAccess(ctx, website, accesslock_contract.AccessLockChange{Protection: access.Protection{Scope: access.ScopeSite}, Password: &pw, Actor: author.Dashboard}); err != nil {
		t.Fatal(err)
	}
	if _, err := apptest.CrawlersOf(t, a.H.Gateway).SetPolicy(ctx, website, cc.Input{Categories: map[string]string{"ai_training": cc.Block}}.Next, crawlers_contract.PolicyChange{Actor: author.Dashboard}); err != nil {
		t.Fatal(err)
	}
	// A key of the store nobody registered, cut into its fields; the fields
	// of "office" are not in the order of the alphabet.
	const custom = "future_nested_v1"
	if err := apptest.DatabaseOf(a.H.Gateway).Put(ctx, custom, []byte(`{"office":{"zone":"north","city":"Bonn"},"night":{"from":"22:00"}}`)); err != nil {
		t.Fatal(err)
	}
	protection := `["entries","` + website + `"]`
	onBoth(t, nodes, accesslocktest.AccessLocksStoreKey, "the protection did not reach both gateways", func(g *group_of_gateways.GroupNode) bool {
		return apptest.AccessLockOf(t, g.H.Gateway).Lookup(website) != nil
	})
	onBoth(t, nodes, custom, "the key did not reach both gateways", func(g *group_of_gateways.GroupNode) bool { return apptest.SameJSON(kvOf(g, custom), kvOf(a, custom)) })
	// The records of the entries nobody will change from here.
	records := func(g *group_of_gateways.GroupNode) string {
		return "protection " + recordOf(g, accesslocktest.AccessLocksStoreKey, protection) + ", key of the sessions " + recordOf(g, accesslocktest.AccessLocksStoreKey, `["key"]`) +
			", office " + recordOf(g, custom, `o["office"]`)
	}
	onBoth(t, nodes, accesslocktest.AccessLocksStoreKey, "the gateways do not hold the same records", func(g *group_of_gateways.GroupNode) bool {
		return records(g) == records(a) && !strings.Contains(records(g), "none")
	})
	before := records(a)

	// Each gateway changes another entry of each value and so writes the
	// value anew, and each takes the change of the other.
	if _, err := apptest.AccessLockOf(t, b.H.Gateway).SetMaintenance(ctx, website, true, "back at noon", author.Dashboard, "admin"); err != nil {
		t.Fatal(err)
	}
	if err := apptest.DatabaseOf(b.H.Gateway).Put(ctx, custom, []byte(`{"office":{"zone":"north","city":"Bonn"},"night":{"from":"23:00"}}`)); err != nil {
		t.Fatal(err)
	}
	onBoth(t, nodes, accesslocktest.AccessLocksStoreKey, "the maintenance mode did not reach both gateways", func(g *group_of_gateways.GroupNode) bool {
		m := apptest.AccessLockOf(t, g.H.Gateway).MaintenanceOf(website)
		return m != nil && m.Message == "back at noon"
	})
	if _, err := apptest.AccessLockOf(t, a.H.Gateway).SetMaintenance(ctx, website, true, "back at one", author.Dashboard, "admin"); err != nil {
		t.Fatal(err)
	}
	if err := apptest.DatabaseOf(a.H.Gateway).Put(ctx, custom, []byte(`{"office":{"zone":"north","city":"Bonn"},"night":{"from":"21:00"}}`)); err != nil {
		t.Fatal(err)
	}
	onBoth(t, nodes, accesslocktest.AccessLocksStoreKey, "the new text of the maintenance mode did not reach both gateways", func(g *group_of_gateways.GroupNode) bool {
		m := apptest.AccessLockOf(t, g.H.Gateway).MaintenanceOf(website)
		return m != nil && m.Message == "back at one"
	})
	onBoth(t, nodes, custom, "the change of the key did not reach both gateways", func(g *group_of_gateways.GroupNode) bool { return apptest.SameJSON(kvOf(g, custom), kvOf(a, custom)) })
	// Now, and after the rounds in which a gateway would publish again.
	deadline := time.Now().Add(1500 * time.Millisecond)
	for time.Now().Before(deadline) {
		for _, g := range nodes {
			if got := records(g); got != before {
				t.Fatalf("%s holds new records of entries nobody changed:\nbefore: %s\nnow:    %s", g.Name, before, got)
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
}

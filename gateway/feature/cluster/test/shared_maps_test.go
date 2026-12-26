//go:build !release

package test

import (
	"bytes"
	"context"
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

// The protections of the websites (access_protections_v1): the first one of
// a group, a change, the removal of the last one and a protection set after
// that on the other gateway; the maintenance mode, which is a map of its
// own in the same value, the same way; and a protection and a maintenance
// mode set on two gateways at the same moment, which are two entries.
func TestGroupSharesAccessProtections(t *testing.T) {
	apptest.Parallel(t)
	a, b := group_of_gateways.Pair(t)
	nodes := []*group_of_gateways.GroupNode{a, b}
	group_of_gateways.InService(t, nodes...)
	ctx := context.Background()
	website := a.H.Gateway.Websites().Websites[0].ID
	const key = accesslocktest.AccessLocksStoreKey
	scope := func(want string) func(g *group_of_gateways.GroupNode) bool {
		return func(g *group_of_gateways.GroupNode) bool {
			e := apptest.AccessLockOf(t, g.H.Gateway).Lookup(website)
			if want == "" {
				return e == nil
			}
			return e != nil && e.Protection.Scope == want
		}
	}
	maintenance := func(want string) func(g *group_of_gateways.GroupNode) bool {
		return func(g *group_of_gateways.GroupNode) bool {
			m := apptest.AccessLockOf(t, g.H.Gateway).MaintenanceOf(website)
			if want == "" {
				return m == nil
			}
			return m != nil && m.Message == want
		}
	}
	pw := "korrekt-pferd-batterie"
	set := func(g *group_of_gateways.GroupNode, p access.Protection) {
		t.Helper()
		if _, err := apptest.AccessLockOf(t, g.H.Gateway).SetAccess(ctx, website, accesslock_contract.AccessLockChange{Protection: p, Password: &pw, Actor: author.Dashboard, User: "admin"}); err != nil {
			t.Fatal(err)
		}
	}

	// The first protection of the group.
	set(a, access.Protection{Scope: access.ScopeSite})
	onBoth(t, nodes, key, "the first protection did not reach both gateways", scope(access.ScopeSite))
	// With it travels the key behind the sessions of visitors: who signed in
	// on one gateway is signed in on the other.
	onBoth(t, nodes, key, "the gateways sign the sessions of visitors with different keys", func(g *group_of_gateways.GroupNode) bool {
		return bytes.Equal(apptest.AccessLockOf(t, g.H.Gateway).Current().Key, apptest.AccessLockOf(t, a.H.Gateway).Current().Key)
	})

	// A change, and at the same moment the maintenance mode on the other
	// gateway: two entries of one value, both stay.
	set(a, access.Protection{Scope: access.ScopePaths, Paths: []string{"/intern"}})
	if _, err := apptest.AccessLockOf(t, b.H.Gateway).SetMaintenance(ctx, website, true, "back at noon", author.Dashboard, "admin"); err != nil {
		t.Fatal(err)
	}
	onBoth(t, nodes, key, "the change of the protection did not reach both gateways", scope(access.ScopePaths))
	onBoth(t, nodes, key, "the maintenance mode did not reach both gateways", maintenance("back at noon"))
	sameStored(t, nodes, key, "after a change on each")

	// The last protection is removed; the maintenance mode stays.
	if ok, err := apptest.AccessLockOf(t, a.H.Gateway).RemoveAccess(ctx, website, author.Dashboard, "admin"); err != nil || !ok {
		t.Fatalf("remove: %v %v", ok, err)
	}
	onBoth(t, nodes, key, "the removal of the last protection did not reach both gateways", scope(""))
	sameStored(t, nodes, key, "after the removal of the last protection")
	staysOnBoth(t, nodes, key, "the last protection was removed", func(g *group_of_gateways.GroupNode) bool {
		return scope("")(g) && maintenance("back at noon")(g)
	})

	// A protection set after that on the other gateway.
	set(b, access.Protection{Scope: access.ScopeSite})
	onBoth(t, nodes, key, "a protection set after the removal did not reach both gateways", scope(access.ScopeSite))
	sameStored(t, nodes, key, "after a protection that followed the removal")

	// The maintenance mode: its text changed on the other gateway, then off
	// (the last one), then on again from the first.
	if _, err := apptest.AccessLockOf(t, a.H.Gateway).SetMaintenance(ctx, website, true, "back at one", author.Dashboard, "admin"); err != nil {
		t.Fatal(err)
	}
	onBoth(t, nodes, key, "the new text of the maintenance mode did not reach both gateways", maintenance("back at one"))
	if _, err := apptest.AccessLockOf(t, b.H.Gateway).SetMaintenance(ctx, website, false, "", author.Dashboard, "admin"); err != nil {
		t.Fatal(err)
	}
	onBoth(t, nodes, key, "the end of the maintenance mode did not reach both gateways", maintenance(""))
	sameStored(t, nodes, key, "after the end of the last maintenance mode")
	if _, err := apptest.AccessLockOf(t, a.H.Gateway).SetMaintenance(ctx, website, true, "again", author.Dashboard, "admin"); err != nil {
		t.Fatal(err)
	}
	onBoth(t, nodes, key, "a maintenance mode set after the last one ended did not reach both gateways", maintenance("again"))
	staysOnBoth(t, nodes, key, "the maintenance mode is on again", func(g *group_of_gateways.GroupNode) bool {
		return scope(access.ScopeSite)(g) && maintenance("again")(g)
	})
	sameStored(t, nodes, key, "at the end")
}

// The crawler policies of the websites (crawler_policies_v1): the first
// policy of a group, a change on the other gateway, and a policy that is
// set back to nothing. A crawler policy has no removal: the entry of the
// website stays with an empty policy.
func TestGroupSharesCrawlerPolicies(t *testing.T) {
	apptest.Parallel(t)
	a, b := group_of_gateways.Pair(t)
	nodes := []*group_of_gateways.GroupNode{a, b}
	group_of_gateways.InService(t, nodes...)
	ctx := context.Background()
	website := a.H.Gateway.Websites().Websites[0].ID
	const key = crawlerstest.CrawlerPoliciesStoreKey
	set := func(g *group_of_gateways.GroupNode, categories map[string]string) {
		t.Helper()
		if _, err := apptest.CrawlersOf(t, g.H.Gateway).SetPolicy(ctx, website, cc.Input{Categories: categories}.Next, crawlers_contract.PolicyChange{Actor: author.Dashboard, User: "admin"}); err != nil {
			t.Fatal(err)
		}
	}
	holds := func(category, want string) func(g *group_of_gateways.GroupNode) bool {
		return func(g *group_of_gateways.GroupNode) bool {
			e := apptest.CrawlersOf(t, g.H.Gateway).CurrentPolicies().Entries[website]
			return e != nil && e.Policy.Categories[category] == want
		}
	}

	set(a, map[string]string{"ai_training": cc.Block})
	onBoth(t, nodes, key, "the first crawler policy did not reach both gateways", holds("ai_training", cc.Block))
	sameStored(t, nodes, key, "after the first policy")

	set(b, map[string]string{"ai_training": cc.Block, "seo_tool": cc.Block})
	onBoth(t, nodes, key, "the change of the crawler policy did not reach both gateways", holds("seo_tool", cc.Block))

	set(a, nil)
	onBoth(t, nodes, key, "the policy set back to nothing did not reach both gateways", func(g *group_of_gateways.GroupNode) bool {
		return holds("ai_training", "")(g) && holds("seo_tool", "")(g)
	})
	sameStored(t, nodes, key, "after the policy was set back")

	set(b, map[string]string{"archive_research": cc.Block})
	onBoth(t, nodes, key, "a policy set after that did not reach both gateways", holds("archive_research", cc.Block))
	staysOnBoth(t, nodes, key, "the policy was set again", holds("archive_research", cc.Block))
	sameStored(t, nodes, key, "at the end")
}

// The browser check (human_check_v1), what the tests of the empty map leave
// open: a change of the policy of a website, and after the removal of the
// last policy both gateways store the same value.
func TestGroupSharesChangesOfTheBrowserCheck(t *testing.T) {
	t.Cleanup(clusterimpl.SetFirstKeysTimes(500*time.Millisecond, 4*time.Second))
	a, b := group_of_gateways.Pair(t)
	nodes := []*group_of_gateways.GroupNode{a, b}
	group_of_gateways.InService(t, nodes...)
	ctx := context.Background()
	website := a.H.Gateway.Websites().Websites[0].ID
	const key = humanchecktest.HumanCheckStoreKey
	mode := func(want string) func(g *group_of_gateways.GroupNode) bool {
		return func(g *group_of_gateways.GroupNode) bool {
			e := apptest.HumanCheckOf(t, g.H.Gateway).Lookup(website)
			if want == "" {
				return e == nil
			}
			return e != nil && e.Policy.Mode == want
		}
	}
	set := func(g *group_of_gateways.GroupNode, m string) {
		t.Helper()
		if _, err := apptest.HumanCheckOf(t, g.H.Gateway).SetPolicy(ctx, website, hc.Policy{Mode: m}, author.Dashboard, "admin"); err != nil {
			t.Fatal(err)
		}
	}
	// The first keys of the group are handed over before anything is set.
	sameStored(t, nodes, key, "after the first keys")

	set(a, hc.ModeAlways)
	onBoth(t, nodes, key, "the first policy did not reach both gateways", mode(hc.ModeAlways))
	set(b, hc.ModeFindings)
	onBoth(t, nodes, key, "the change of the policy did not reach both gateways", mode(hc.ModeFindings))
	sameStored(t, nodes, key, "after a change of the policy")

	if err := apptest.HumanCheckOf(t, b.H.Gateway).RemovePolicy(ctx, website); err != nil {
		t.Fatal(err)
	}
	onBoth(t, nodes, key, "the removal of the last policy did not reach both gateways", mode(""))
	sameStored(t, nodes, key, "after the removal of the last policy")
	staysOnBoth(t, nodes, key, "the last policy was removed", mode(""))

	set(a, hc.ModeAlways)
	onBoth(t, nodes, key, "a policy set after the removal did not reach both gateways", mode(hc.ModeAlways))
	sameStored(t, nodes, key, "at the end")
}

// A gateway that ran alone with a crawler policy, a protection and a
// maintenance mode forms a group with a gateway that held all three once
// and removed them, so it stores their maps empty. Each keeps what it
// holds: the empty map of one says nothing about the entries of the other.
func TestGroupKeepsWebsiteMapsOfANodeThatJoinsOneWithEmptyMaps(t *testing.T) {
	apptest.Parallel(t)
	nodes := group_of_gateways.NewGroup(t, "web-1", "web-2")
	held, emptied := nodes[0], nodes[1]
	ctx := context.Background()
	pw := "korrekt-pferd-batterie"
	fill := func(h *apptest.Harness) string {
		t.Helper()
		website := h.Gateway.Websites().Websites[0].ID
		if _, err := apptest.CrawlersOf(t, h.Gateway).SetPolicy(ctx, website, cc.Input{Categories: map[string]string{"ai_training": cc.Block}}.Next, crawlers_contract.PolicyChange{Actor: author.Dashboard}); err != nil {
			t.Fatal(err)
		}
		if _, err := apptest.AccessLockOf(t, h.Gateway).SetAccess(ctx, website, accesslock_contract.AccessLockChange{Protection: access.Protection{Scope: access.ScopeSite}, Password: &pw, Actor: author.Dashboard}); err != nil {
			t.Fatal(err)
		}
		if _, err := apptest.AccessLockOf(t, h.Gateway).SetMaintenance(ctx, website, true, "back at noon", author.Dashboard, "admin"); err != nil {
			t.Fatal(err)
		}
		return website
	}
	solo := apptest.New(t, apptest.Options{Dir: held.Dir})
	website := fill(solo)
	if err := solo.Stop(); err != nil {
		t.Fatal(err)
	}
	solo = apptest.New(t, apptest.Options{Dir: emptied.Dir})
	fill(solo)
	if ok, err := apptest.AccessLockOf(t, solo.Gateway).RemoveAccess(ctx, website, author.Dashboard, "admin"); err != nil || !ok {
		t.Fatalf("remove: %v %v", ok, err)
	}
	if _, err := apptest.AccessLockOf(t, solo.Gateway).SetMaintenance(ctx, website, false, "", author.Dashboard, "admin"); err != nil {
		t.Fatal(err)
	}
	if err := solo.Stop(); err != nil {
		t.Fatal(err)
	}

	// The gateway with the empty maps is there first.
	emptied.Start(t)
	emptied.H.WaitFor("the mesh of web-2 listens", func() bool { return group_of_gateways.NodeOf(emptied.H).Addr() != "" })
	held.Start(t)
	group_of_gateways.InService(t, nodes...)
	all := func(g *group_of_gateways.GroupNode) bool {
		e := apptest.AccessLockOf(t, g.H.Gateway).Lookup(website)
		m := apptest.AccessLockOf(t, g.H.Gateway).MaintenanceOf(website)
		c := apptest.CrawlersOf(t, g.H.Gateway).CurrentPolicies().Entries[website]
		return e != nil && e.Protection.Scope == access.ScopeSite && m != nil && m.Message == "back at noon" &&
			c != nil && c.Policy.Categories["ai_training"] == cc.Block
	}
	onBoth(t, nodes, accesslocktest.AccessLocksStoreKey, "the protection, the maintenance mode and the crawler policy of web-1 are not on both gateways", all)
	staysOnBoth(t, nodes, accesslocktest.AccessLocksStoreKey, "both gateways hold what web-1 brought", all)
	sameStored(t, nodes, accesslocktest.AccessLocksStoreKey, "after web-1 joined")
	sameStored(t, nodes, crawlerstest.CrawlerPoliciesStoreKey, "after web-1 joined")
}

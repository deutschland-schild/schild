//go:build !release

package test

import (
	"context"
	"fmt"
	"github.com/deutschland-schild/schild/contract/integration"
	"net/netip"
	"sort"
	"strings"
	"testing"
	"time"

	contractapi "github.com/deutschland-schild/schild/contract/agentapi"
	"github.com/deutschland-schild/schild/contract/config"
	"github.com/deutschland-schild/schild/gateway/internal/apptest"
	"github.com/deutschland-schild/schild/gateway/internal/apptest/group_of_gateways"
	allowlist_contract "github.com/deutschland-schild/schild/gateway/internal/feature/allowlist"
	allowlist "github.com/deutschland-schild/schild/gateway/internal/feature/allowlist/impl"
	"github.com/deutschland-schild/schild/gateway/internal/feature/behaviour"
)

// The rule exceptions (rule_exceptions_v3): the first one of a group, a
// change (one of its rules is taken out), the removal of the last one and
// an exception set after that on the other gateway. Each gateway builds
// its rules with what it took.
func TestGroupSharesRuleExceptions(t *testing.T) {
	// Not parallel: an exception needs a website with host names, and the
	// harness sets the environment for a Caddyfile.
	a, b := websitesPair(t)
	nodes := []*group_of_gateways.GroupNode{a, b}
	ctx := context.Background()
	const key = apptest.RuleExceptionsKey
	rulesOf := func(g *group_of_gateways.GroupNode) string {
		var out []string
		for _, x := range apptest.RuleExceptionsOf(g.H.Gateway).AllExceptions() {
			out = append(out, fmt.Sprintf("%s:%s:%s", x.Key, x.Path, strings.Join(x.Rules, "+")))
		}
		sort.Strings(out)
		return strings.Join(out, " ")
	}
	holds := func(want string) func(g *group_of_gateways.GroupNode) bool {
		return func(g *group_of_gateways.GroupNode) bool { return rulesOf(g) == want }
	}

	x, err := apptest.CreateRuleException(ctx, a.H.Gateway, contractapi.ExceptionRequest{Website: "a.example", Path: "/admin", Target: "ARGS:html", Repository: "crs", Rules: []string{"941100", "941160"}, Reason: "editor"})
	if err != nil {
		t.Fatal(err)
	}
	onBoth(t, nodes, key, "the first rule exception did not reach both gateways", holds(fmt.Sprintf("%s:/admin:941100+941160", x.Key)))

	if ok, err := apptest.RemoveRuleException(ctx, b.H.Gateway, x.Key, []string{"941160"}); err != nil || !ok {
		t.Fatalf("take a rule out: %v %v", ok, err)
	}
	onBoth(t, nodes, key, "the change of the rule exception did not reach both gateways", holds(fmt.Sprintf("%s:/admin:941100", x.Key)))
	sameStored(t, nodes, key, "after a change")

	if ok, err := apptest.RemoveRuleException(ctx, a.H.Gateway, x.Key, nil); err != nil || !ok {
		t.Fatalf("remove: %v %v", ok, err)
	}
	onBoth(t, nodes, key, "the removal of the last rule exception did not reach both gateways", holds(""))
	sameStored(t, nodes, key, "after the removal of the last exception")

	y, err := apptest.CreateRuleException(ctx, b.H.Gateway, contractapi.ExceptionRequest{Website: "b.example", Path: "/cms", Target: "ARGS:body", Repository: "crs", Rules: []string{"941100"}, Reason: "editor"})
	if err != nil {
		t.Fatal(err)
	}
	want := holds(fmt.Sprintf("%s:/cms:941100", y.Key))
	onBoth(t, nodes, key, "a rule exception set after the removal did not reach both gateways", want)
	staysOnBoth(t, nodes, key, "the rule exception was set again", want)
	sameStored(t, nodes, key, "at the end")
}

// What people change in the settings of the behaviour rules
// (behaviour_runtime_config_v1): two that change different fields of one scenario
// on two gateways at the same moment both keep their change, and a threshold set
// back to the config is set back on both.
func TestGroupSharesBehaviourSettings(t *testing.T) {
	apptest.Parallel(t)
	a, b := group_of_gateways.Pair(t)
	nodes := []*group_of_gateways.GroupNode{a, b}
	group_of_gateways.InService(t, nodes...)
	const key = "behaviour_runtime_config_v1"
	change := func(g *group_of_gateways.GroupNode, modes map[string]string, thresholds map[string]config.Thresholds) {
		t.Helper()
		if err := g.H.Module[behaviour.Rules]().ChangeScenarios(t.Context(), modes, thresholds, nil); err != nil {
			t.Fatal(err)
		}
	}
	holds := func(mode string, count int) func(g *group_of_gateways.GroupNode) bool {
		return func(g *group_of_gateways.GroupNode) bool {
			s := g.H.BehaviourSettings().Scenarios.PathProbing
			return s.Mode == mode && s.Thresholds.Count == count
		}
	}
	change(a, map[string]string{config.ScenarioPathProbing: "observe"}, nil)
	change(b, nil, map[string]config.Thresholds{config.ScenarioPathProbing: {Count: 44}})
	onBoth(t, nodes, key, "the mode and the threshold are not both on both gateways", holds("observe", 44))
	change(b, nil, map[string]config.Thresholds{config.ScenarioPathProbing: {}})
	onBoth(t, nodes, key, "the threshold was not set back on both gateways", holds("observe", 0))
	staysOnBoth(t, nodes, key, "the threshold came back", holds("observe", 0))
	sameStored(t, nodes, key, "at the end")
}

// The rate limits of the dashboard (behaviour_rate_limits_v1): the first
// one, one more on the other gateway at the same moment, a change, and the
// removal down to the last one.
func TestGroupSharesRateLimits(t *testing.T) {
	apptest.Parallel(t)
	a, b := group_of_gateways.Pair(t)
	nodes := []*group_of_gateways.GroupNode{a, b}
	group_of_gateways.InService(t, nodes...)
	ctx := context.Background()
	const key = apptest.DashboardLimitsKey
	limit := func(id string, n int) config.RateLimit {
		return config.RateLimit{ID: id, Route: "/api/" + id + "/*", Methods: []string{"POST"}, Limit: n, Per: config.PeriodOf(time.Minute), Burst: n + 2, Mode: "observe"}
	}
	// set stores the limits of a gateway the way the dashboard does: the
	// list it holds, with one limit added, changed or left out.
	set := func(g *group_of_gateways.GroupNode, change func(list []config.RateLimit) []config.RateLimit) {
		t.Helper()
		rules := g.H.Module[behaviour.Rules]()
		if err := rules.SetDashboardLimits(ctx, change(rules.DashboardLimits())); err != nil {
			t.Fatal(err)
		}
	}
	add := func(l config.RateLimit) func([]config.RateLimit) []config.RateLimit {
		return func(list []config.RateLimit) []config.RateLimit {
			return append(append([]config.RateLimit{}, list...), l)
		}
	}
	drop := func(id string) func([]config.RateLimit) []config.RateLimit {
		return func(list []config.RateLimit) []config.RateLimit {
			out := []config.RateLimit{}
			for _, l := range list {
				if l.ID != id {
					out = append(out, l)
				}
			}
			return out
		}
	}
	// holds: the limits in force, as "id=limit".
	holds := func(want string) func(g *group_of_gateways.GroupNode) bool {
		return func(g *group_of_gateways.GroupNode) bool {
			var out []string
			for _, l := range g.H.Module[behaviour.Rules]().DashboardLimits() {
				out = append(out, fmt.Sprintf("%s=%d", l.ID, l.Limit))
			}
			sort.Strings(out)
			return strings.Join(out, " ") == want
		}
	}

	set(a, add(limit("rl-orders", 10)))
	onBoth(t, nodes, key, "the first rate limit did not reach both gateways", holds("rl-orders=10"))

	// One more on each gateway at the same moment: both stay.
	set(a, add(limit("rl-login", 5)))
	set(b, add(limit("rl-search", 30)))
	onBoth(t, nodes, key, "two rate limits added at the same moment are not both on both gateways", holds("rl-login=5 rl-orders=10 rl-search=30"))

	set(b, func(list []config.RateLimit) []config.RateLimit {
		out := append([]config.RateLimit{}, list...)
		for i := range out {
			if out[i].ID == "rl-orders" {
				out[i].Limit, out[i].Burst = 20, 22
			}
		}
		return out
	})
	onBoth(t, nodes, key, "the change of a rate limit did not reach both gateways", holds("rl-login=5 rl-orders=20 rl-search=30"))

	set(a, drop("rl-login"))
	set(a, drop("rl-search"))
	onBoth(t, nodes, key, "the removal of two rate limits did not reach both gateways", holds("rl-orders=20"))
	set(b, drop("rl-orders"))
	onBoth(t, nodes, key, "the removal of the last rate limit did not reach both gateways", holds(""))
	staysOnBoth(t, nodes, key, "the last rate limit was removed", holds(""))
	sameStored(t, nodes, key, "after the removal of the last rate limit")

	set(b, add(limit("rl-again", 7)))
	onBoth(t, nodes, key, "a rate limit set after the removal did not reach both gateways", holds("rl-again=7"))
	sameStored(t, nodes, key, "at the end")
}

// The own addresses and the blocks of one website (website_allowlist_v1,
// website_blocks_v1), as a portal sets them: the first entry, one on each
// gateway at the same moment, the removal down to the last one, and an
// entry set after that on the other gateway.
func TestGroupSharesWebsiteAllowlistAndBlocks(t *testing.T) {
	apptest.Parallel(t)
	a, b := group_of_gateways.Pair(t)
	nodes := []*group_of_gateways.GroupNode{a, b}
	group_of_gateways.InService(t, nodes...)
	ctx := context.Background()
	website := a.H.Gateway.Websites().Websites[0].ID
	ids := func(key, want string) func(g *group_of_gateways.GroupNode) bool {
		return func(g *group_of_gateways.GroupNode) bool { return idsOf(g, key) == want }
	}
	sorted := func(ids ...string) string {
		sort.Strings(ids)
		return strings.Join(ids, " ")
	}

	// Own addresses.
	own := func(g *group_of_gateways.GroupNode) *allowlist.AllowlistService {
		return apptest.ModuleOf[*allowlist.AllowlistService](g.H.Gateway)
	}
	passes := func(g *group_of_gateways.GroupNode, ip string) bool {
		lvl, _, _ := own(g).MatchFor(netip.MustParseAddr(ip), website, time.Now())
		return !lvl.IsZero()
	}
	const allowKey = apptest.WebsiteAllowlistKey
	allow := func(g *group_of_gateways.GroupNode, ip string) string {
		t.Helper()
		e, err := own(g).AddToWebsite(ctx, allowlist_contract.WebsiteAllowlistEntry{Website: website, IP: ip, Label: "office", TokenID: "pk_test", TokenLabel: "portal"})
		if err != nil {
			t.Fatal(err)
		}
		return e.ID
	}
	first := allow(a, "198.51.100.10")
	onBoth(t, nodes, allowKey, "the first own address of a website did not reach both gateways", ids(allowKey, first))
	onBoth(t, nodes, allowKey, "the own address of the website does not pass on both gateways", func(g *group_of_gateways.GroupNode) bool { return passes(g, "198.51.100.10") })
	x, y := allow(a, "198.51.100.11"), allow(b, "198.51.100.12")
	onBoth(t, nodes, allowKey, "two own addresses added at the same moment are not both on both gateways", ids(allowKey, sorted(first, x, y)))
	for _, id := range []string{first, x} {
		if removal, err := own(b).RemoveFromWebsite(ctx, website, id); err != nil || removal != integration.Removed {
			t.Fatalf("remove %s: %v %v", id, removal, err)
		}
	}
	onBoth(t, nodes, allowKey, "the removal of two own addresses did not reach both gateways", ids(allowKey, y))
	if removal, err := own(a).RemoveFromWebsite(ctx, website, y); err != nil || removal != integration.Removed {
		t.Fatalf("remove %s: %v %v", y, removal, err)
	}
	onBoth(t, nodes, allowKey, "the removal of the last own address did not reach both gateways", ids(allowKey, ""))
	onBoth(t, nodes, allowKey, "an own address that was removed still passes", func(g *group_of_gateways.GroupNode) bool { return !passes(g, "198.51.100.12") })
	sameStored(t, nodes, allowKey, "after the removal of the last own address")
	again := allow(b, "198.51.100.13")
	onBoth(t, nodes, allowKey, "an own address set after the removal did not reach both gateways", ids(allowKey, again))
	staysOnBoth(t, nodes, allowKey, "an own address was set again", ids(allowKey, again))
	sameStored(t, nodes, allowKey, "at the end")

	// Blocks set by hand.
	const blockKey = apptest.WebsiteBlocksKey
	block := func(g *group_of_gateways.GroupNode, ip string) string {
		t.Helper()
		blk, err := apptest.AddWebsiteBlock(ctx, g.H.Gateway, website, ip, "abuse", time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		return blk.ID
	}
	listed := func(want string) func(g *group_of_gateways.GroupNode) bool {
		return func(g *group_of_gateways.GroupNode) bool {
			var got []string
			for _, blk := range apptest.BlockedAddressesOf(g.H.Gateway).BlockedFor(ctx, website) {
				got = append(got, blk.ID)
			}
			return sorted(got...) == want
		}
	}
	first = block(a, "203.0.113.90")
	onBoth(t, nodes, blockKey, "the first block of a website did not reach both gateways", listed(first))
	x, y = block(a, "203.0.113.91"), block(b, "203.0.113.92")
	onBoth(t, nodes, blockKey, "two blocks set at the same moment are not both on both gateways", listed(sorted(first, x, y)))
	for _, id := range []string{first, y} {
		if ok, err := apptest.RemoveWebsiteBlock(ctx, a.H.Gateway, website, id); err != nil || !ok {
			t.Fatalf("remove %s: %v %v", id, ok, err)
		}
	}
	onBoth(t, nodes, blockKey, "the removal of two blocks did not reach both gateways", listed(x))
	if ok, err := apptest.RemoveWebsiteBlock(ctx, b.H.Gateway, website, x); err != nil || !ok {
		t.Fatalf("remove %s: %v %v", x, ok, err)
	}
	onBoth(t, nodes, blockKey, "the removal of the last block did not reach both gateways", listed(""))
	sameStored(t, nodes, blockKey, "after the removal of the last block")
	again = block(a, "203.0.113.93")
	onBoth(t, nodes, blockKey, "a block set after the removal did not reach both gateways", listed(again))
	staysOnBoth(t, nodes, blockKey, "a block was set again", listed(again))
	sameStored(t, nodes, blockKey, "at the end")
}

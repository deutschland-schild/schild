//go:build !release

package test

import (
	"context"
	"encoding/base64"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/deutschland-schild/schild/contract/author"
	contract "github.com/deutschland-schild/schild/contract/integration"
	"github.com/deutschland-schild/schild/contract/rules"
	"github.com/deutschland-schild/schild/gateway/feature/integration_api/integration_apitest"
	"github.com/deutschland-schild/schild/gateway/feature/storage"
	"github.com/deutschland-schild/schild/gateway/feature/storage/retention"
	"github.com/deutschland-schild/schild/gateway/feature/waf/ruleset"
	"github.com/deutschland-schild/schild/gateway/feature/waf/waftest"
	"github.com/deutschland-schild/schild/gateway/internal/apptest"
	"github.com/deutschland-schild/schild/gateway/internal/apptest/group_of_gateways"
)

// The settings of the rules the dashboard changes (waf_runtime_config_v1), those of
// the gateway (settings_overlay_v1), and who set the state of a rule repository
// (rules_mode_by_v1): a setting set, changed on the other gateway, and set back to what the file says, so
// the last entry of both values is gone; then a setting on each gateway at
// the same moment, the first ones after that.
func TestGroupSharesTheSettingsOverlayDownToItsLastEntry(t *testing.T) {
	apptest.Parallel(t)
	a, b := group_of_gateways.Pair(t)
	nodes := []*group_of_gateways.GroupNode{a, b}
	group_of_gateways.InService(t, nodes...)
	ctx := context.Background()
	const key = apptest.RulesKey
	base := a.H.Module[*waftest.WAFService]().EnforcementMode(rules.RepoCRS)
	state := func(g *group_of_gateways.GroupNode, s rules.EnforcementMode, reset bool) {
		t.Helper()
		if _, err := g.H.Module[*waftest.WAFService]().SetEnforcementMode(ctx, rules.RepoCRS, s, reset, ruleset.Actor{Kind: author.Dashboard}); err != nil {
			t.Fatal(err)
		}
	}
	runs := func(want rules.EnforcementMode) func(g *group_of_gateways.GroupNode) bool {
		return func(g *group_of_gateways.GroupNode) bool {
			return g.H.Module[*waftest.WAFService]().EnforcementMode(rules.RepoCRS) == want
		}
	}
	first, second := rules.EnforcementDetect, rules.EnforcementOff
	if base == first {
		first = rules.EnforcementBlock
	}

	state(a, first, false)
	onBoth(t, nodes, key, "the first setting did not reach both gateways", runs(first))
	sameStored(t, nodes, apptest.RuleModeByKey, "after the first setting")
	state(b, second, false)
	onBoth(t, nodes, key, "the change of a setting did not reach both gateways", runs(second))
	sameStored(t, nodes, key, "after a change")

	// Back to what the config says: the row and the note of who set
	// the state hold nothing any more.
	state(a, rules.EnforcementMode{}, true)
	onBoth(t, nodes, key, "a setting set back to the file did not reach both gateways", runs(base))
	sameStored(t, nodes, key, "after the last setting was set back")
	sameStored(t, nodes, apptest.RuleModeByKey, "after the last setting was set back")
	staysOnBoth(t, nodes, key, "the last setting was set back", runs(base))
	for _, g := range nodes {
		if v := kvOf(g, key); !apptest.SameJSON(v, `{}`) {
			t.Errorf("%s still stores settings after the last one was set back: %s", g.Name, v)
		}
	}

	// Two settings on two gateways at the same moment.
	days := func(g *group_of_gateways.GroupNode, events, summaries *int) {
		t.Helper()
		if err := g.H.Module[storage.Storage]().ChangeRetention(ctx, retention.RetentionRuntimeConfig{EventsDays: events, SummariesDays: summaries}); err != nil {
			t.Fatal(err)
		}
	}
	n := func(v int) *int { return &v }
	days(a, n(11), nil)
	days(b, nil, n(200))
	onBoth(t, nodes, retention.StoreKey, "two settings changed at the same moment are not both on both gateways", func(g *group_of_gateways.GroupNode) bool {
		r := g.H.Module[storage.Storage]().Retention()
		return r.EventsDays == 11 && r.SummariesDays == 200
	})
	sameStored(t, nodes, retention.StoreKey, "at the end")
	sameStored(t, nodes, key, "at the end")
	if !runs(base)(a) || !runs(base)(b) {
		t.Error("the setting that was set back is set again")
	}
	for repository, g := range map[rules.Repository]*group_of_gateways.GroupNode{rules.RepoCrowdsec: a, rules.RepoLocal: b} {
		if _, err := g.H.Module[*waftest.WAFService]().SetEnforcementMode(ctx, repository, rules.EnforcementOff, false, ruleset.Actor{Kind: author.Dashboard}); err != nil {
			t.Fatal(err)
		}
	}
	onBoth(t, nodes, key, "two states changed at the same moment are not both on both gateways", func(g *group_of_gateways.GroupNode) bool {
		w := g.H.Module[*waftest.WAFService]()
		return w.EnforcementMode(rules.RepoCrowdsec) == rules.EnforcementOff && w.EnforcementMode(rules.RepoLocal) == rules.EnforcementOff
	})
	sameStored(t, nodes, key, "at the end")
}

// The keys of portals (integration_portal_keys_v1), a key of the store
// nobody registered: a list that is cut into its keys while it holds some
// and is one piece while it is empty. The first key, one more on each
// gateway at the same moment, a change of one, the removal down to the
// last one, and a key added after that on the other gateway.
func TestGroupSharesPortalKeysDownToTheLastOne(t *testing.T) {
	apptest.Parallel(t)
	a, b := group_of_gateways.Pair(t)
	nodes := []*group_of_gateways.GroupNode{a, b}
	group_of_gateways.InService(t, nodes...)
	ctx := context.Background()
	const key = integration_apitest.PortalKeysStoreKey
	update := func(g *group_of_gateways.GroupNode, f func(list []integration_apitest.PortalKey) []integration_apitest.PortalKey) {
		t.Helper()
		err := integration_apitest.NewPortalKeys(apptest.DatabaseOf(g.H.Gateway)).Update(ctx, func(list []integration_apitest.PortalKey) ([]integration_apitest.PortalKey, error) {
			return f(list), nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	add := func(g *group_of_gateways.GroupNode, label string) string {
		t.Helper()
		secret := contract.NewKey()
		now := time.Now()
		k := integration_apitest.PortalKey{ID: contract.KeyID(secret), Hash: contract.HashKey(secret), SignKey: base64.StdEncoding.EncodeToString(contract.NewSignKey()),
			Label: label, AllWebsites: true, Allow: []string{}, Created: integration_apitest.FormatPortalKeyTime(now), Expires: integration_apitest.FormatPortalKeyTime(now.Add(24 * time.Hour))}
		update(g, func(list []integration_apitest.PortalKey) []integration_apitest.PortalKey { return append(list, k) })
		return k.ID
	}
	drop := func(g *group_of_gateways.GroupNode, id string) {
		t.Helper()
		update(g, func(list []integration_apitest.PortalKey) []integration_apitest.PortalKey {
			out := []integration_apitest.PortalKey{}
			for _, k := range list {
				if k.ID != id {
					out = append(out, k)
				}
			}
			return out
		})
	}
	// holds: the keys a gateway lists, as "id=label".
	holds := func(want ...string) func(g *group_of_gateways.GroupNode) bool {
		sort.Strings(want)
		return func(g *group_of_gateways.GroupNode) bool {
			list, err := integration_apitest.NewPortalKeys(apptest.DatabaseOf(g.H.Gateway)).List(ctx)
			if err != nil {
				return false
			}
			var got []string
			for _, k := range list {
				got = append(got, k.ID+"="+k.Label)
			}
			sort.Strings(got)
			return strings.Join(got, " ") == strings.Join(want, " ")
		}
	}

	first := add(a, "shop")
	onBoth(t, nodes, key, "the first portal key did not reach both gateways", holds(first+"=shop"))
	x, y := add(a, "blog"), add(b, "wiki")
	onBoth(t, nodes, key, "two portal keys added at the same moment are not both on both gateways", holds(first+"=shop", x+"=blog", y+"=wiki"))
	update(b, func(list []integration_apitest.PortalKey) []integration_apitest.PortalKey {
		for i := range list {
			if list[i].ID == first {
				list[i].Label = "shop of the customer"
			}
		}
		return list
	})
	onBoth(t, nodes, key, "the change of a portal key did not reach both gateways", holds(first+"=shop of the customer", x+"=blog", y+"=wiki"))

	drop(a, first)
	drop(a, y)
	onBoth(t, nodes, key, "the removal of two portal keys did not reach both gateways", holds(x+"=blog"))
	drop(b, x)
	onBoth(t, nodes, key, "the removal of the last portal key did not reach both gateways", holds())
	sameStored(t, nodes, key, "after the removal of the last portal key")
	staysOnBoth(t, nodes, key, "the last portal key was removed", holds())

	again := add(a, "again")
	onBoth(t, nodes, key, "a portal key added after the removal did not reach both gateways", holds(again+"=again"))
	staysOnBoth(t, nodes, key, "a portal key was added again", holds(again+"=again"))
	sameStored(t, nodes, key, "at the end")
}

// The key of client pseudonyms (agent_pseudonym_key_v1) is one piece. Each
// gateway makes one at the first call that needs it; made on two gateways
// at the same moment, the later one stands on both, so an agent that asks
// either gateway reads the same pseudonym for a client from then on.
func TestGroupEndsWithOnePseudonymKey(t *testing.T) {
	apptest.Parallel(t)
	a, b := group_of_gateways.Pair(t)
	nodes := []*group_of_gateways.GroupNode{a, b}
	group_of_gateways.InService(t, nodes...)
	ctx := context.Background()
	const key = "agent_pseudonym_key_v1"
	ka, err := apptest.DatabaseOf(a.H.Gateway).PseudonymKey(ctx)
	if err != nil {
		t.Fatal(err)
	}
	kb, err := apptest.DatabaseOf(b.H.Gateway).PseudonymKey(ctx)
	if err != nil {
		t.Fatal(err)
	}
	onBoth(t, nodes, key, "the gateways keep two keys of client pseudonyms", func(g *group_of_gateways.GroupNode) bool {
		return kvOf(g, key) != "" && kvOf(g, key) == kvOf(a, key)
	})
	staysOnBoth(t, nodes, key, "the gateways hold one key", func(g *group_of_gateways.GroupNode) bool { return kvOf(g, key) == kvOf(a, key) })
	if got := kvOf(a, key); got != string(ka) && got != string(kb) {
		t.Errorf("the key of the group is neither of the two keys that were made")
	}
	for _, g := range nodes {
		if k, err := apptest.DatabaseOf(g.H.Gateway).PseudonymKey(ctx); err != nil || string(k) != kvOf(a, key) {
			t.Errorf("%s does not answer with the key of the group: %v", g.Name, err)
		}
	}
}

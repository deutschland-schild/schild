//go:build !release

package test

import (
	"context"
	"strings"
	"testing"

	contract "github.com/deutschland-schild/schild/contract/cluster"
	"github.com/deutschland-schild/schild/gateway/internal/apptest"
	"github.com/deutschland-schild/schild/gateway/internal/apptest/group_of_gateways"
)

// A node that already holds its own value for a shared setting and joins a
// group holding a different value takes the group's value and keeps its own in
// cluster.db (table replaced).
func TestJoinKeepsReplacedOwnValue(t *testing.T) {
	apptest.Parallel(t)
	a, b := group_of_gateways.Pair(t)
	ctx := context.Background()

	a.H.WaitFor("web-1 is in service", func() bool { return group_of_gateways.ClusterOf(a.H.Gateway).InService() })
	if err := apptest.DatabaseOf(a.H.Gateway).Put(ctx, "custom_join_test_v1", []byte(`{"choice":"from-group"}`)); err != nil {
		t.Fatal(err)
	}
	a.H.WaitFor("web-1 published its key", func() bool {
		rec, err := group_of_gateways.NodeOf(a.H).Get(contract.ClassSettings, contract.EntryID("custom_join_test_v1", `o["choice"]`))
		return err == nil && rec != nil
	})
	b.H.WaitFor("web-2 received the key", func() bool {
		v, err := apptest.DatabaseOf(b.H.Gateway).Get(ctx, "custom_join_test_v1")
		return err == nil && strings.Contains(string(v), `"from-group"`)
	})

	// Prepare web-3 with its own conflicting value before it joins the group.
	c := &group_of_gateways.GroupNode{
		Dir:        t.TempDir(),
		Addr:       apptest.FreeAddr(t),
		Name:       "web-3",
		SecretFile: a.SecretFile,
		Peers:      []string{a.Addr, b.Addr},
	}
	pre := apptest.New(t, apptest.Options{Dir: c.Dir})
	if err := apptest.DatabaseOf(pre.Gateway).Put(ctx, "custom_join_test_v1", []byte(`{"choice":"from-joiner"}`)); err != nil {
		t.Fatal(err)
	}
	if err := pre.Stop(); err != nil {
		t.Fatal(err)
	}

	// Now start web-3 as a member of the group.
	c.Start(t)
	c.H.WaitFor("web-3 took the group's value", func() bool {
		v, err := apptest.DatabaseOf(c.H.Gateway).Get(ctx, "custom_join_test_v1")
		return err == nil && strings.Contains(string(v), `"from-group"`)
	})

	// Kept after the value of the group was written.
	wantKey := `settings/custom_join_test_v1 o["choice"]`
	c.H.WaitFor("web-3 kept its own value in cluster.db (table replaced)", func() bool {
		return string(group_of_gateways.ReplacedKeys(t, c)[wantKey]) == `"from-joiner"`
	})
}

// When two fresh nodes start a new group, the non-keeper takes the first
// browser-check keys from the keeper and keeps its own replaced keys in
// cluster.db (table replaced).
func TestFirstBrowserCheckKeysKeepReplacedValues(t *testing.T) {
	apptest.Parallel(t)
	a, b := group_of_gateways.Pair(t)
	b.H.WaitFor("both nodes share browser-check keys", func() bool {
		x, y := apptest.HumanCheckOf(t, a.H.Gateway).Current(), apptest.HumanCheckOf(t, b.H.Gateway).Current()
		return x != nil && y != nil && len(x.ClearanceKey) > 0 &&
			string(x.ClearanceKey) == string(y.ClearanceKey) &&
			string(x.ChallengeKey) == string(y.ChallengeKey)
	})

	// The node that took the other's keys must have kept its replaced
	// human_check_v1 keys in cluster.db.
	hasHumanCheckReplaced := func(g *group_of_gateways.GroupNode) bool {
		for k := range group_of_gateways.ReplacedKeys(t, g) {
			if strings.HasPrefix(k, "settings/human_check_v1 ") {
				return true
			}
		}
		return false
	}
	b.H.WaitFor("one node kept its replaced human_check_v1 keys in cluster.db", func() bool {
		return hasHumanCheckReplaced(a) || hasHumanCheckReplaced(b)
	})
}

//go:build !release

package test

import (
	"context"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	contract "github.com/deutschland-schild/schild/contract/cluster"
	clusterimpl "github.com/deutschland-schild/schild/gateway/feature/cluster/internal"
	"github.com/deutschland-schild/schild/gateway/feature/hot_path"
	"github.com/deutschland-schild/schild/gateway/internal/apptest"
	"github.com/deutschland-schild/schild/gateway/internal/apptest/group_of_gateways"
)

// The gateways of a group can have different modules (contracts/cluster.md section 5,
// "Modules"). A gateway shares what its own modules share, keeps the records of the rest, and
// takes them when a module comes back.

func addUser(t *testing.T, g *group_of_gateways.GroupNode, name string) {
	t.Helper()
	if _, err := apptest.DatabaseOf(g.H.Gateway).DB().Exec(`INSERT INTO users(name, hash, role, created_ms) VALUES(?, 'x', 'admin', 1)`, name); err != nil {
		t.Fatal(err)
	}
}

func removeUser(t *testing.T, g *group_of_gateways.GroupNode, name string) {
	t.Helper()
	if _, err := apptest.DatabaseOf(g.H.Gateway).DB().Exec(`DELETE FROM users WHERE name = ?`, name); err != nil {
		t.Fatal(err)
	}
}

// usersOf are the names of the accounts of a gateway.
func usersOf(g *group_of_gateways.GroupNode) string {
	g.H.T.Helper()
	rows, err := apptest.DatabaseOf(g.H.Gateway).DB().Query(`SELECT name FROM users ORDER BY name`)
	if err != nil {
		g.H.T.Fatal(err)
	}
	defer rows.Close()
	var names []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			g.H.T.Fatal(err)
		}
		names = append(names, name)
	}
	return strings.Join(names, " ")
}

func hasRecord(g *group_of_gateways.GroupNode, class, thing, key string, deleted bool) bool {
	rec, err := group_of_gateways.NodeOf(g.H).Get(class, contract.EntryID(thing, key))
	return err == nil && rec != nil && rec.Deleted == deleted
}

func restart(t *testing.T, g *group_of_gateways.GroupNode, without string) {
	t.Helper()
	if err := g.H.Stop(); err != nil {
		t.Fatal(err)
	}
	g.Without = without
	g.Start(t)
}

// comesToRest waits until both gateways say of each other that every class is the same, and
// looks whether the loop of the shared things rests and nothing was repaired.
func comesToRest(t *testing.T, nodes ...*group_of_gateways.GroupNode) {
	t.Helper()
	for _, g := range nodes {
		g.H.WaitFor(g.Name+" finds the state of the other the same", func() bool {
			for _, m := range group_of_gateways.StateOf(g.H).Status().Members {
				if m.State == "self" {
					continue
				}
				for _, class := range []string{"settings", "access", "logins"} {
					if m.SharedState[class] != "same" {
						return false
					}
				}
			}
			return true
		})
	}
	before := make([]int64, len(nodes))
	for i, g := range nodes {
		before[i] = group_of_gateways.StateOf(g.H).SharedRounds()
	}
	time.Sleep(3 * time.Second)
	for i, g := range nodes {
		s := group_of_gateways.StateOf(g.H)
		if n := s.SharedRounds() - before[i]; n > 4 {
			t.Errorf("%s: the loop of the shared things does not rest, %d rounds in 3 s", g.Name, n)
		}
		if s.StateDiffers() || s.StateRepairs() != 0 {
			t.Errorf("%s: a difference (%v) or a repair (%d) although only the modules differ", g.Name, s.StateDiffers(), s.StateRepairs())
		}
	}
}

func TestNodesWithDifferentModulesComeToRest(t *testing.T) {
	t.Cleanup(clusterimpl.SetStateDiffTimes(time.Second, 2*time.Second, 2*time.Second))
	for _, c := range []struct {
		without string
		change  func(t *testing.T, a *group_of_gateways.GroupNode)
		class   string
		thing   string
		key     string
	}{
		{"schild.waf", func(t *testing.T, a *group_of_gateways.GroupNode) {
			setKey(t, a, apptest.RulesKey, `{"crs":{"state":"detect"}}`)
		}, contract.ClassSettings, apptest.RulesKey, `["crs","state"]`},
		{"schild.dashboard", func(t *testing.T, a *group_of_gateways.GroupNode) { addUser(t, a, "anna") },
			contract.ClassLogins, "users", `["anna"]`},
		// A map that was empty before: the record of the empty map stays next to the policy in it.
		{"schild.crawlers", func(t *testing.T, a *group_of_gateways.GroupNode) {
			setKey(t, a, "crawler_policies_v1", `{"entries":{}}`)
			a.H.WaitFor("web-1 hands over the empty map", func() bool {
				return hasRecord(a, contract.ClassSettings, "crawler_policies_v1", `["entries"]`, false)
			})
			setKey(t, a, "crawler_policies_v1", `{"entries":{"shop.example":{"mode":"allow"}}}`)
		}, contract.ClassSettings, "crawler_policies_v1", `["entries","shop.example"]`},
	} {
		t.Run(c.without, func(t *testing.T) {
			nodes := group_of_gateways.NewGroup(t, "web-1", "web-2")
			a, b := nodes[0], nodes[1]
			b.Without = c.without
			a.Start(t)
			b.Start(t)
			group_of_gateways.InService(t, a, b)
			c.change(t, a)
			b.H.WaitFor("web-2 keeps the record", func() bool { return hasRecord(b, c.class, c.thing, c.key, false) })
			comesToRest(t, a, b)
			if c.class == contract.ClassSettings && kvOf(b, c.thing) != "" {
				t.Errorf("web-2 put a value of a module it lacks into its store: %s", kvOf(b, c.thing))
			}
			if got := usersOf(b); c.without == "schild.dashboard" && got != "" {
				t.Errorf("web-2 has the accounts %q without the dashboard", got)
			}
			// What both share is shared as ever, and a real difference in the class still shows.
			setKey(t, b, "future_feature_v1", `{"on":true}`)
			onBoth(t, nodes, "future_feature_v1", "a setting did not reach both", func(g *group_of_gateways.GroupNode) bool {
				return apptest.SameJSON(kvOf(g, "future_feature_v1"), `{"on":true}`)
			})
			if err := group_of_gateways.StateOf(b.H).BreakSharedKey(context.Background(), "future_feature_v1", []byte(`{"on":false}`)); err != nil {
				t.Fatal(err)
			}
			a.H.WaitFor("web-1 sees a real difference", func() bool { return sharedStateOf(a, b.Name)["settings"] == "differs" })
		})
	}
}

func setKey(t *testing.T, g *group_of_gateways.GroupNode, key, value string) {
	t.Helper()
	if err := apptest.DatabaseOf(g.H.Gateway).Put(context.Background(), key, []byte(value)); err != nil {
		t.Fatal(err)
	}
}

// A module leaves the build of web-2. An account is deleted on web-1, and the records of the
// removal are long gone when the module comes back. The account must not.
func TestAModuleThatComesBackBringsNothingOld(t *testing.T) {
	for _, c := range []struct {
		name string
		// meanwhile happens to web-2 while it runs without the module.
		meanwhile func(t *testing.T, b *group_of_gateways.GroupNode)
	}{
		{"the note says what left", func(*testing.T, *group_of_gateways.GroupNode) {}},
		{"web-2 was away for 31 days, too", func(t *testing.T, b *group_of_gateways.GroupNode) {
			if err := b.H.Stop(); err != nil {
				t.Fatal(err)
			}
			group_of_gateways.ExecCluster(t, b.ClusterDir(), `UPDATE meta SET v = ? WHERE k = 'mark:in_step_at'`, fmt.Sprint(time.Now().Add(-31*24*time.Hour).UnixMilli()))
			b.Start(t)
			b.H.WaitFor("web-2 is in service", func() bool { return group_of_gateways.StateOf(b.H).InService() })
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			a, b := group_of_gateways.Pair(t)
			nodes := []*group_of_gateways.GroupNode{a, b}
			group_of_gateways.InService(t, a, b)
			addUser(t, b, "deleted")
			addUser(t, b, "kept")
			for _, g := range nodes {
				g.H.WaitFor(g.Name+" has both accounts", func() bool { return usersOf(g) == "deleted kept" })
			}
			a.H.WaitFor("web-2 is done", func() bool { return hasRecord(b, contract.ClassLogins, "users", `["kept"]`, false) })
			// As after an upgrade: a release before this one left no note.
			if err := b.H.Stop(); err != nil {
				t.Fatal(err)
			}
			group_of_gateways.ExecCluster(t, b.ClusterDir(), `DELETE FROM meta WHERE k = 'mark:shared_things'`)
			b.Without = "schild.dashboard"
			b.Start(t)
			removeUser(t, a, "deleted")
			addUser(t, a, "new")
			b.H.WaitFor("web-2 keeps what changed", func() bool {
				return hasRecord(b, contract.ClassLogins, "users", `["deleted"]`, true) && hasRecord(b, contract.ClassLogins, "users", `["new"]`, false)
			})
			if got := usersOf(b); got != "deleted kept" {
				t.Errorf("web-2 changed the table of a module it lacks: %q", got)
			}
			// 30 days later the removal is forgotten everywhere.
			group_of_gateways.ExecCluster(t, a.ClusterDir(), `DELETE FROM records WHERE class = 'logins' AND deleted = 1`)
			group_of_gateways.ExecCluster(t, b.ClusterDir(), `DELETE FROM records WHERE class = 'logins' AND deleted = 1`)
			c.meanwhile(t, b)
			// The module comes back while no other gateway can be reached.
			if err := a.H.Stop(); err != nil {
				t.Fatal(err)
			}
			restart(t, b, "")
			b.H.WaitFor("web-2 alone has the accounts of the group", func() bool { return usersOf(b) == "kept new" })
			if group_of_gateways.NodeOf(b.H).Synced() {
				t.Error("web-2 is in step with nobody")
			}
			a.Start(t)
			group_of_gateways.InService(t, a, b)
			addUser(t, b, "later")
			for _, g := range nodes {
				g.H.WaitFor(g.Name+" has the accounts of the group", func() bool { return usersOf(g) == "kept later new" })
			}
			time.Sleep(2 * time.Second)
			if usersOf(a) != "kept later new" || usersOf(b) != "kept later new" {
				t.Errorf("a deleted account came back: web-1 %q, web-2 %q", usersOf(a), usersOf(b))
			}
			if n := *group_of_gateways.StateOf(b.H).Status().Replaced; n == 0 {
				t.Error("what web-2 gave up is not kept")
			}
		})
	}
}

// The module comes back on a gateway that was away for more than 30 days itself.
func TestAModuleThatComesBackAfterALongAbsence(t *testing.T) {
	a, b := group_of_gateways.Pair(t)
	group_of_gateways.InService(t, a, b)
	addUser(t, a, "deleted")
	addUser(t, a, "kept")
	b.H.WaitFor("web-2 has both accounts", func() bool { return usersOf(b) == "deleted kept" })
	restart(t, b, "schild.dashboard")
	group_of_gateways.InService(t, a, b)
	if err := b.H.Stop(); err != nil {
		t.Fatal(err)
	}
	removeUser(t, a, "deleted")
	a.H.WaitFor("web-1 published the removal", func() bool { return tombstones(t, a.ClusterDir(), "logins") > 0 })
	group_of_gateways.ExecCluster(t, a.ClusterDir(), `DELETE FROM records WHERE class = 'logins' AND deleted = 1`)
	group_of_gateways.ExecCluster(t, b.ClusterDir(), `UPDATE meta SET v = ? WHERE k = 'mark:in_step_at'`, fmt.Sprint(time.Now().Add(-31*24*time.Hour).UnixMilli()))
	// At first nobody can be reached. Nothing of the old accounts may go into a record.
	if err := a.H.Stop(); err != nil {
		t.Fatal(err)
	}
	b.Without = ""
	b.Start(t)
	time.Sleep(3 * time.Second)
	if usersOf(b) != "deleted kept" || group_of_gateways.StateOf(b.H).InService() {
		t.Errorf("web-2 knows nothing of its group yet: accounts %q, in service %v", usersOf(b), group_of_gateways.StateOf(b.H).InService())
	}
	for _, name := range []string{"deleted", "kept"} {
		if hasRecord(b, contract.ClassLogins, "users", `["`+name+`"]`, false) {
			t.Errorf("web-2 made a record of its old account %q", name)
		}
	}
	a.Start(t)
	group_of_gateways.InService(t, a, b)
	b.H.WaitFor("web-2 has the accounts of the group", func() bool { return usersOf(b) == "kept" })
	time.Sleep(2 * time.Second)
	if usersOf(a) != "kept" || usersOf(b) != "kept" {
		t.Errorf("a deleted account came back: web-1 %q, web-2 %q", usersOf(a), usersOf(b))
	}
}

// No gateway has the module for a while. The records stay, and so does what they say.
func TestAModuleThatNobodyHadComesBack(t *testing.T) {
	a, b := group_of_gateways.Pair(t)
	nodes := []*group_of_gateways.GroupNode{a, b}
	group_of_gateways.InService(t, a, b)
	addUser(t, a, "anna")
	b.H.WaitFor("web-2 has the account", func() bool { return usersOf(b) == "anna" })
	restart(t, a, "schild.dashboard")
	restart(t, b, "schild.dashboard")
	group_of_gateways.InService(t, a, b)
	restart(t, a, "")
	restart(t, b, "")
	group_of_gateways.InService(t, a, b)
	time.Sleep(2 * time.Second)
	for _, g := range nodes {
		if got := usersOf(g); got != "anna" {
			t.Errorf("%s has the accounts %q", g.Name, got)
		}
	}
}

// A module is new to the group, and only web-2 has data of it.
func TestANewModuleHandsOverWhatNobodyElseHas(t *testing.T) {
	a, b := group_of_gateways.Pair(t)
	group_of_gateways.InService(t, a, b)
	addUser(t, b, "anna")
	a.H.WaitFor("web-1 has the account", func() bool { return usersOf(a) == "anna" })
	restart(t, a, "schild.dashboard")
	restart(t, b, "schild.dashboard")
	group_of_gateways.InService(t, a, b)
	for _, g := range []*group_of_gateways.GroupNode{a, b} {
		if err := g.H.Stop(); err != nil {
			t.Fatal(err)
		}
	}
	// As if the group never had the module.
	for _, g := range []*group_of_gateways.GroupNode{a, b} {
		group_of_gateways.ExecCluster(t, g.ClusterDir(), `DELETE FROM records WHERE class = 'logins'`)
		group_of_gateways.ExecCluster(t, g.ClusterDir(), `DELETE FROM meta WHERE k LIKE '%logins/users%'`)
		group_of_gateways.ExecCluster(t, g.ClusterDir(), `UPDATE meta SET v = '{}' WHERE k = 'mark:shared_things'`)
	}
	b.Without = ""
	b.Start(t)
	time.Sleep(3 * time.Second)
	if hasRecord(b, contract.ClassLogins, "users", `["anna"]`, false) {
		t.Error("web-2 handed its account over before it knew what the group has")
	}
	a.Start(t)
	group_of_gateways.InService(t, a, b)
	a.H.WaitFor("web-1 keeps the record of the account", func() bool { return hasRecord(a, contract.ClassLogins, "users", `["anna"]`, false) })
	if got := usersOf(b); got != "anna" {
		t.Errorf("web-2 has the accounts %q", got)
	}
}

// A gateway keeps the records of things its build does not know, table or setting, and hands
// them on to a gateway that never met the one that wrote them.
func TestThingsOfUnknownModulesAreHandedOn(t *testing.T) {
	nodes := group_of_gateways.NewGroup(t, "web-1", "web-2", "web-3")
	a, b, c := nodes[0], nodes[1], nodes[2]
	for _, g := range nodes {
		g.Peers = nil
	}
	b.Peers, c.Peers = []string{a.Addr}, []string{b.Addr}
	a.Start(t)
	a.H.WaitFor("the mesh of web-1 listens", func() bool { return group_of_gateways.NodeOf(a.H).Addr() != "" })
	b.Start(t)
	group_of_gateways.InService(t, a, b)
	unknown := []struct{ class, thing, key string }{
		{contract.ClassAccess, "visitor_passes", `["p1"]`},
		{contract.ClassLogins, "passkeys", `["k1"]`},
		{contract.ClassSettings, "third_party_rules_v1", `["entries","shop.example"]`},
	}
	for _, u := range unknown {
		if _, err := group_of_gateways.NodeOf(a.H).Publish(u.class, contract.EntryID(u.thing, u.key), contract.NewValue(u.key, []byte(`{"a":1}`), "web-1"), false, time.Time{}); err != nil {
			t.Fatal(err)
		}
	}
	// The module leaves web-1, too: from now on nobody in the group has it.
	restart(t, a, "")
	group_of_gateways.InService(t, a, b)
	has := func(g *group_of_gateways.GroupNode) func() bool {
		return func() bool {
			return !slices.ContainsFunc(unknown, func(u struct{ class, thing, key string }) bool { return !hasRecord(g, u.class, u.thing, u.key, false) })
		}
	}
	b.H.WaitFor("web-2 keeps the records", has(b))
	comesToRest(t, a, b)
	if err := a.H.Stop(); err != nil {
		t.Fatal(err)
	}
	c.Start(t)
	c.H.WaitFor("web-3 got the records from web-2", has(c))
	for _, g := range []*group_of_gateways.GroupNode{b, c} {
		if v := kvOf(g, "third_party_rules_v1"); v != "" {
			t.Errorf("%s put a value of an unknown module into its store: %s", g.Name, v)
		}
	}
	// And a removal of such an entry goes the same way.
	u := unknown[1]
	if _, err := group_of_gateways.NodeOf(b.H).Publish(u.class, contract.EntryID(u.thing, u.key), &contract.Value{K: u.key, Node: "web-2"}, true, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	c.H.WaitFor("web-3 knows the removal", func() bool { return hasRecord(c, u.class, u.thing, u.key, true) })
}

func TestTheDashboardNamesAMissingModule(t *testing.T) {
	nodes := group_of_gateways.NewGroup(t, "web-1", "web-2")
	a, b := nodes[0], nodes[1]
	b.Without = "schild.geo"
	a.Start(t)
	b.Start(t)
	group_of_gateways.InService(t, a, b)
	for _, g := range nodes {
		g.H.WaitFor(g.Name+" names the module web-2 lacks", func() bool {
			for _, m := range group_of_gateways.StateOf(g.H).Status().Members {
				if want := m.Name == "web-2"; want != slices.Equal(m.ModulesMissing, []string{"geo"}) || (!want && m.ModulesMissing != nil) {
					return false
				}
			}
			return slices.Contains(group_of_gateways.StateOf(g.H).Reasons(), "cluster_modules_differ")
		})
	}
}

// web-2 is a build without schild.waf. While the cluster has rules switched on it refuses every
// request, because an attacker would get past them there. It needs no other gateway to know.
func TestWithoutWAFRequestsAreRefusedWhileTheClusterHasRules(t *testing.T) {
	nodes := group_of_gateways.NewGroup(t, "web-1", "web-2")
	a, b := nodes[0], nodes[1]
	b.Without = "schild.waf"
	a.Start(t)
	b.Start(t)
	group_of_gateways.InService(t, a, b)
	status := func() int {
		resp := b.H.Visit(http.MethodGet, "/", "198.51.100.7", "", "")
		_ = resp.Body.Close()
		return resp.StatusCode
	}
	answers := func(when string, want int) {
		t.Helper()
		b.H.WaitFor(fmt.Sprintf("%s: web-2 answers %d", when, want), func() bool { return status() == want })
		if ready := b.H.Module[hot_path.HotPath]().Loaded(); ready != (want == http.StatusOK) {
			t.Errorf("%s: web-2 says of itself that it can inspect requests: %v", when, ready)
		}
	}
	answers("no rules", http.StatusOK)
	setKey(t, a, apptest.RulesKey, `{"crs":{"state":"detect"}}`)
	answers("rules on", http.StatusServiceUnavailable)
	setKey(t, a, apptest.RulesKey, `{"crs":{"state":"off"}}`)
	answers("rules off again", http.StatusOK)
	setKey(t, a, apptest.RulesKey, `{"crs":{"state":"block"}}`)
	answers("rules on again", http.StatusServiceUnavailable)

	if err := a.H.Stop(); err != nil {
		t.Fatal(err)
	}
	restart(t, b, "schild.waf")
	if got := status(); got != http.StatusServiceUnavailable {
		t.Errorf("restarted with nobody reachable: web-2 answers %d", got)
	}
	restart(t, b, "")
	b.H.WaitFor("web-2 has the module again and serves", func() bool { return status() == http.StatusOK })
}

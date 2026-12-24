//go:build !release

package core_test

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	contractapi "github.com/deutschland-schild/schild/contract/agentapi"
	contract "github.com/deutschland-schild/schild/contract/cluster"
	"github.com/deutschland-schild/schild/gateway/internal/apptest"
	"github.com/deutschland-schild/schild/gateway/internal/core"
	clusterimpl "github.com/deutschland-schild/schild/gateway/internal/feature/cluster/impl"
	"github.com/deutschland-schild/schild/gateway/internal/feature/cluster/impl/mesh"
	"github.com/deutschland-schild/schild/gateway/internal/feature/storage/store"
)

// A rule exception is known by its key, the hash of what it holds for, and
// a group shares it as one entry per rule (ADR-0006). These tests set, change
// and remove exceptions on two gateways at the same moment: each gateway
// has stored its change and handed it over before it hears of the other
// (HoldRuleExceptionSync). No gateway picks an identity, so none of them
// depends on which gateway hands over first; each runs both orders.

// xreq asks for an exception for the field html of a path of a.example.
func xreq(path string, rules ...string) contractapi.ExceptionRequest {
	return contractapi.ExceptionRequest{Website: "a.example", Path: path, Target: "ARGS:html", Repository: "crs", Rules: rules, Reason: "edit"}
}

// xkey is the key of what xreq(path) asks for.
func xkey(path string) string {
	return contractapi.ExceptionKey("a.example", path, "ARGS:html", "crs")
}

// listed is what a gateway lists, as "path[rules]" per exception. Two
// exceptions for one path show as two.
func listed(g *groupNode) string {
	var out []string
	for _, x := range g.h.Gateway.RuleExceptions() {
		out = append(out, fmt.Sprintf("%s[%s]", x.Path, strings.Join(x.Rules, ",")))
	}
	sort.Strings(out)
	return strings.Join(out, " ")
}

// grantsOf is what a gateway stores, in the order of the entry keys, every
// field as stored.
func grantsOf(g *groupNode) string {
	gs := g.h.Gateway.ExceptionGrants()
	sort.Slice(gs, func(i, j int) bool {
		return contractapi.GrantEntryKey(gs[i].Key, gs[i].Rule) < contractapi.GrantEntryKey(gs[j].Key, gs[j].Rule)
	})
	out, _ := json.Marshal(gs)
	return string(out)
}

// replacedRows counts the rows of cluster.db (table replaced) whose key
// starts with prefix: what a gateway gave up and kept.
func replacedRows(t *testing.T, g *groupNode, prefix string) (n int) {
	t.Helper()
	db, err := sql.Open("sqlite", "file:"+filepath.Join(g.clusterDir(), "cluster.db")+"?mode=ro")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := db.QueryRow(`SELECT count(*) FROM replaced WHERE k LIKE ? || '%'`, prefix).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// settled waits until both gateways list exactly want, looks that it stays
// so, and compares what they store, field by field, and the record of
// every rule.
func settled(t *testing.T, nodes []*groupNode, what, want string) {
	t.Helper()
	const key = core.RuleExceptionsKey
	is := func(g *groupNode) bool { return listed(g) == want }
	onBoth(t, nodes, key, what+": the gateways do not list "+want, is)
	staysOnBoth(t, nodes, key, what+": the gateways listed "+want, is)
	onBoth(t, nodes, key, what+": the gateways store different rule exceptions", func(g *groupNode) bool {
		return grantsOf(g) == grantsOf(nodes[0])
	})
	for _, gr := range nodes[0].h.Gateway.ExceptionGrants() {
		entry := contractapi.GrantEntryKey(gr.Key, gr.Rule)
		rec := recordOf(nodes[0], key, entry)
		if rec == "none" {
			t.Fatalf("%s: %s holds no record of rule %s of %s", what, nodes[0].name, gr.Rule, gr.Path)
		}
		for _, g := range nodes[1:] {
			if got := recordOf(g, key, entry); got != rec {
				t.Fatalf("%s: the record of rule %s of %s is %s on %s and %s on %s", what, gr.Rule, gr.Path, rec, nodes[0].name, got, g.name)
			}
		}
	}
}

// atTheSameMoment runs onA on web-1 and onB on web-2 while neither hears
// of the other, then lets first hand over first.
func atTheSameMoment(t *testing.T, a, b, first *groupNode, onA, onB func()) {
	t.Helper()
	releaseA, releaseB := stateOf(a.h).HoldRuleExceptionSync(), stateOf(b.h).HoldRuleExceptionSync()
	done := false
	release := func() {
		if done {
			return
		}
		done = true
		if first == b {
			releaseB()
			releaseA()
		} else {
			releaseA()
			releaseB()
		}
	}
	defer release()
	onA()
	onB()
	release()
}

func mustCreate(t *testing.T, g *groupNode, req contractapi.ExceptionRequest) contractapi.RuleException {
	t.Helper()
	x, err := g.h.Gateway.CreateRuleException(context.Background(), req)
	if err != nil {
		t.Fatalf("%s: set %s: %v", g.name, req.Path, err)
	}
	return x
}

func mustRemove(t *testing.T, g *groupNode, key string, rules ...string) {
	t.Helper()
	if ok, err := g.h.Gateway.RemoveRuleException(context.Background(), key, rules); err != nil || !ok {
		t.Fatalf("%s: remove %v of %s: %v %v", g.name, rules, key, ok, err)
	}
}

// bothOrders runs a case once with each gateway handing over first, each
// time on paths of its own.
func bothOrders(t *testing.T, a, b *groupNode, run func(first *groupNode, path func(string) string)) {
	t.Helper()
	for i, first := range []*groupNode{a, b} {
		run(first, func(p string) string { return fmt.Sprintf("%s-%d", p, i) })
	}
}

// The case of the review (round 2, D): web-1 sets an exception for /r79 and
// one for /r204, web-2 sets the one for /r204 at the same moment. The group
// holds the one for /r204 once, under the same key on both, and one removal
// removes it everywhere. With an id derived into 100000 slots the two paths
// met in one slot, web-1 gave /r204 its second choice, and the group held
// /r204 twice.
func TestTheSameExceptionOnTwoGatewaysIsOne(t *testing.T) {
	a, b := websitesPair(t)
	nodes := []*groupNode{a, b}
	bothOrders(t, a, b, func(first *groupNode, path func(string) string) {
		var x, y contractapi.RuleException
		atTheSameMoment(t, a, b, first, func() {
			mustCreate(t, a, xreq(path("/r79"), "941100"))
			x = mustCreate(t, a, xreq(path("/r204"), "941100"))
		}, func() {
			y = mustCreate(t, b, xreq(path("/r204"), "941100"))
		})
		if x.Key != y.Key || x.Key != xkey(path("/r204")) {
			t.Fatalf("the same request got the keys %s and %s, want %s on both", x.Key, y.Key, xkey(path("/r204")))
		}
		want := fmt.Sprintf("%s[941100] %s[941100]", path("/r204"), path("/r79"))
		settled(t, nodes, "the same exception set on both gateways", want)
		// The numbers of the generated rules are each gateway's own: web-1
		// numbered /r79 first, web-2 never did.
		if x.RuleNumber == y.RuleNumber {
			t.Fatalf("both gateways gave the rule of %s the number %d: web-1 set another exception before it", path("/r204"), x.RuleNumber)
		}
		for _, g := range nodes {
			for _, e := range g.h.Gateway.RuleExceptions() {
				if e.RuleNumber < contractapi.ExceptionIDMin || e.RuleNumber > contractapi.ExceptionIDMax {
					t.Fatalf("%s: the rule of %s has the number %d", g.name, e.Path, e.RuleNumber)
				}
			}
		}
		// One removal, on the gateway that did not hand over first.
		other := a
		if first == a {
			other = b
		}
		mustRemove(t, other, x.Key)
		mustRemove(t, other, xkey(path("/r79")))
		settled(t, nodes, "the exception removed on one gateway", "")
	})
}

// Round 2, H: two requests for one value in the same second by the same
// author, one with a part of the rules of the other, and two with different
// rules. The exception holds the rules of both on both gateways, whichever
// hands over first. A rule both set says the same on both; only its
// reason, author and time are those of one request.
func TestRulesSetForOneValueAtTheSameMomentAddUp(t *testing.T) {
	a, b := websitesPair(t)
	nodes := []*groupNode{a, b}
	for _, c := range []struct {
		name     string
		onA, onB []string
		want     string
	}{
		{"a part of the rules", []string{"941100", "941160"}, []string{"941100"}, "941100,941160"},
		{"more rules", []string{"941100"}, []string{"941100", "941160", "941180"}, "941100,941160,941180"},
		{"other rules", []string{"941100"}, []string{"941160"}, "941100,941160"},
	} {
		bothOrders(t, a, b, func(first *groupNode, path func(string) string) {
			p := path("/" + strings.ReplaceAll(c.name, " ", "-"))
			var x, y contractapi.RuleException
			atTheSameMoment(t, a, b, first,
				func() { x = mustCreate(t, a, xreq(p, c.onA...)) },
				func() { y = mustCreate(t, b, xreq(p, c.onB...)) })
			if x.Key != y.Key {
				t.Fatalf("%s: one value got the keys %s and %s", c.name, x.Key, y.Key)
			}
			settled(t, nodes, c.name+" on the other gateway", fmt.Sprintf("%s[%s]", p, c.want))
			mustRemove(t, first, x.Key)
			settled(t, nodes, c.name+": removed", "")
		})
	}
}

// An exception is changed by taking rules out (ADR-0006). It stands under its
// key with the rest, with its reason and time, and keeps the number of its
// rule on each gateway.
func TestAnExceptionKeepsItsKeyWhenRulesAreTakenOut(t *testing.T) {
	a, b := websitesPair(t)
	nodes := []*groupNode{a, b}
	x := mustCreate(t, a, xreq("/edit", "941100", "941160", "941180"))
	settled(t, nodes, "an exception with three rules", "/edit[941100,941160,941180]")
	numbers := map[string]int{}
	for _, g := range nodes {
		numbers[g.name] = g.h.Gateway.RuleExceptions()[0].RuleNumber
	}
	mustRemove(t, b, x.Key, "941160")
	settled(t, nodes, "a rule taken out on the other gateway", "/edit[941100,941180]")
	for _, g := range nodes {
		got := g.h.Gateway.RuleExceptions()[0]
		if got.Key != x.Key || got.RuleNumber != numbers[g.name] || got.Reason != x.Reason || got.Created != x.Created || got.SetBy != x.SetBy {
			t.Fatalf("%s: the exception after the change is %+v, set as %+v with the rule number %d", g.name, got, x, numbers[g.name])
		}
	}
	// Setting the smaller exception on its own and then making the larger
	// one as small leaves one exception, not two that say the same.
	y := mustCreate(t, a, xreq("/edit", "941100"))
	if y.Key != x.Key || strings.Join(y.Rules, ",") != "941100,941180" {
		t.Fatalf("a request for a rule the exception holds answered %+v", y)
	}
	mustRemove(t, a, x.Key, "941180")
	settled(t, nodes, "the larger exception made as small as the smaller", "/edit[941100]")
}

// Two gateways take different rules out of one exception at the same
// moment. Both removals hold, and neither gateway reads the other's as a
// loss: nothing is kept in table replaced.
func TestRemovalsOfDifferentRulesAtTheSameMomentBothHold(t *testing.T) {
	a, b := websitesPair(t)
	nodes := []*groupNode{a, b}
	bothOrders(t, a, b, func(first *groupNode, path func(string) string) {
		p := path("/form")
		x := mustCreate(t, a, xreq(p, "941100", "941160", "941180"))
		settled(t, nodes, "an exception with three rules", p+"[941100,941160,941180]")
		atTheSameMoment(t, a, b, first,
			func() { mustRemove(t, a, x.Key, "941100") },
			func() { mustRemove(t, b, x.Key, "941160") })
		settled(t, nodes, "two rules taken out on two gateways", p+"[941180]")
		mustRemove(t, first, x.Key)
		settled(t, nodes, "removed", "")
	})
	for _, g := range nodes {
		if n := replacedRows(t, g, "settings/"+core.RuleExceptionsKey); n != 0 {
			t.Fatalf("%s kept %d entries of the rule exceptions as given up; two removals lose nothing", g.name, n)
		}
	}
}

// One gateway removes an exception while the other takes a rule out of it:
// it is gone on both. One gateway removes it while the other sets one more
// rule for the same value: the exception stands with that rule, the request
// of the same moment is not lost.
func TestRemovalOnOneGatewayAndChangeOnTheOther(t *testing.T) {
	a, b := websitesPair(t)
	nodes := []*groupNode{a, b}
	bothOrders(t, a, b, func(first *groupNode, path func(string) string) {
		p := path("/page")
		x := mustCreate(t, a, xreq(p, "941100", "941160"))
		settled(t, nodes, "an exception with two rules", p+"[941100,941160]")
		atTheSameMoment(t, a, b, first,
			func() { mustRemove(t, a, x.Key) },
			func() { mustRemove(t, b, x.Key, "941100") })
		settled(t, nodes, "removed on one gateway, a rule taken out on the other", "")

		x = mustCreate(t, b, xreq(p, "941100", "941160"))
		settled(t, nodes, "set again", p+"[941100,941160]")
		atTheSameMoment(t, a, b, first,
			func() { mustRemove(t, a, x.Key) },
			func() { mustCreate(t, b, xreq(p, "941180")) })
		settled(t, nodes, "removed on one gateway, one more rule on the other", p+"[941180]")
		mustRemove(t, a, x.Key)
		settled(t, nodes, "removed", "")
	})
}

// startWebsites starts a gateway of a group with the three websites.
func startWebsites(t *testing.T, g *groupNode) {
	t.Helper()
	g.h = apptest.New(t, apptest.Options{Dir: g.dir, Caddyfile: threeWebsites, ModuleSettings: g.moduleSettings()})
	if nodeOf(g.h) == nil {
		t.Fatalf("%s: no cluster node", g.name)
	}
}

// A gateway that restarts lists the exceptions it held, under their keys
// and with the numbers its rules had, and takes what the group changed
// meanwhile.
func TestRuleExceptionsAfterARestart(t *testing.T) {
	a, b := websitesPair(t)
	nodes := []*groupNode{a, b}
	mustCreate(t, a, xreq("/first", "941100"))
	x := mustCreate(t, b, xreq("/second", "941100", "941160"))
	settled(t, nodes, "two exceptions", "/first[941100] /second[941100,941160]")
	before := map[string]int{}
	for _, e := range b.h.Gateway.RuleExceptions() {
		before[e.Key] = e.RuleNumber
	}
	if err := b.h.Stop(); err != nil {
		t.Fatal(err)
	}
	mustRemove(t, a, x.Key, "941160")
	mustCreate(t, a, xreq("/third", "941100"))
	startWebsites(t, b)
	inService(t, a, b)
	settled(t, nodes, "after the restart of web-2", "/first[941100] /second[941100] /third[941100]")
	for _, e := range b.h.Gateway.RuleExceptions() {
		if n, held := before[e.Key]; held && n != e.RuleNumber {
			t.Fatalf("web-2 gave the rule of %s the number %d, it had %d before the restart", e.Path, e.RuleNumber, n)
		}
	}
}

// v2Exception is an exception as 0.1.0-alpha.15 stored it.
func v2Exception(id int, path, created string, rules ...string) map[string]any {
	return map[string]any{"id": id, "website": "a.example", "hosts": []string{"a.example", "www.a.example"}, "path": path, "target": "ARGS:html",
		"repository": "crs", "rules": rules, "reason": "from before", "set_by": "dashboard", "token_id": "", "token_label": "", "created": created}
}

// putV2 writes rule_exceptions_v2 into the store of a gateway that does
// not run, as the earlier build left it.
func putV2(t *testing.T, g *groupNode, list ...map[string]any) {
	t.Helper()
	st, err := store.Open(filepath.Join(g.dir, "data", "schild.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	raw, _ := json.Marshal(list)
	if err := st.Put(context.Background(), core.RuleExceptionsV2Key, raw); err != nil {
		t.Fatal(err)
	}
	// The earlier build knew neither the grants nor the numbers.
	for _, key := range []string{core.RuleExceptionsKey, core.ExceptionNumbersKey} {
		if err := st.Delete(context.Background(), key); err != nil {
			t.Fatal(err)
		}
	}
}

// Two gateways of a group that held the same list of the earlier build
// (rule_exceptions_v2, exceptions under numbers) start with this build:
// both list every exception once, under the same key, and nothing is given
// up. The list holds what the earlier builds left behind: one exception
// under two numbers (set on both gateways at the same moment), and two
// exceptions for one value with different rules. Neither gateway hands
// rule_exceptions_v2 to the group or takes it.
func TestGroupTakesOverTheExceptionsOfTheEarlierBuild(t *testing.T) {
	// A group that runs, then both gateways stop for the upgrade.
	a, b := websitesPair(t)
	nodes := []*groupNode{a, b}
	for _, g := range nodes {
		if err := g.h.Stop(); err != nil {
			t.Fatal(err)
		}
	}
	old := []map[string]any{
		v2Exception(1900000, "/plain", "2026-12-01T10:00:00Z", "941100"),
		v2Exception(1940441, "/twice", "2026-12-02T10:00:00Z", "941100"),
		v2Exception(1956568, "/twice", "2026-12-02T10:00:00Z", "941100"),
		v2Exception(1900007, "/split", "2026-12-03T10:00:00Z", "941100"),
		v2Exception(1900008, "/split", "2026-12-04T10:00:00Z", "941160"),
	}
	putV2(t, a, old...)
	// web-2 holds the same exceptions in another order, as a list of the
	// earlier build may, and one more that was set on it after web-1 was
	// stopped for its upgrade.
	putV2(t, b, append([]map[string]any{old[4], old[2], old[0], old[1], old[3]}, v2Exception(1900009, "/late", "2026-12-05T10:00:00Z", "941100"))...)

	// One after the other: web-1 runs this build alone first.
	startWebsites(t, a)
	a.h.WaitFor("the mesh of web-1 listens", func() bool { return nodeOf(a.h).Addr() != "" })
	const want = "/plain[941100] /split[941100,941160] /twice[941100]"
	if got := listed(a); got != want {
		t.Fatalf("web-1 lists %s after its upgrade, want %s", got, want)
	}
	for _, e := range a.h.Gateway.RuleExceptions() {
		wantID := map[string]int{"/plain": 1900000, "/twice": 1940441, "/split": 1900007}[e.Path]
		if e.RuleNumber != wantID || e.Key != xkey(e.Path) || e.Reason != "from before" {
			t.Fatalf("web-1 took over %+v, want the rule number %d and the key of its value", e, wantID)
		}
	}
	// web-2 ran the earlier build while web-1 already shared the grants. It
	// noted the thing it did not know as a key of the store, and it holds
	// the notes of what it brought in step of rule_exceptions_v2.
	b.writeStopped(t, nil, func(n *mesh.Node) {
		for mark, v := range map[string]string{
			clusterimpl.MarkGenericThings:         `["rule_exceptions_v2","rule_exceptions_v3"]`,
			"entries:settings/rule_exceptions_v2": `{"[1900000]":"00","[1940441]":"00","[1956568]":"00","[1900007]":"00","[1900008]":"00"}`,
		} {
			if err := n.SetMark(mark, v); err != nil {
				t.Fatal(err)
			}
		}
	})
	startWebsites(t, b)
	inService(t, a, b)
	settled(t, nodes, "both gateways upgraded", "/late[941100] "+want)
	for _, g := range nodes {
		for _, id := range stateOf(g.h).SharedGenericIDs() {
			if id == core.RuleExceptionsKey || id == core.RuleExceptionsV2Key {
				t.Errorf("%s shares %s as a key of the store without its codec", g.name, id)
			}
		}
	}
	for _, g := range nodes {
		if n := replacedRows(t, g, "settings/"); n != 0 {
			t.Errorf("%s gave up %d entries at the upgrade", g.name, n)
		}
		recs, err := nodeOf(g.h).State(contract.ClassSettings)
		if err != nil {
			t.Fatal(err)
		}
		for _, rec := range recs {
			if thing, _ := contract.ThingOf(rec.Class, rec.ID); thing == core.RuleExceptionsV2Key {
				t.Errorf("%s holds a record of %s: this build shares the exceptions as %s only", g.name, thing, core.RuleExceptionsKey)
			}
		}
		// The row of the earlier build stays as it was, for a way back.
		if kvOf(g, core.RuleExceptionsV2Key) == "" {
			t.Errorf("%s dropped the row %s", g.name, core.RuleExceptionsV2Key)
		}
	}
	// What was removed after the upgrade stays removed after a restart:
	// the row of the earlier build is taken over once.
	mustRemove(t, a, xkey("/twice"))
	settled(t, nodes, "an exception of before removed", "/late[941100] /plain[941100] /split[941100,941160]")
	if err := b.h.Stop(); err != nil {
		t.Fatal(err)
	}
	startWebsites(t, b)
	inService(t, a, b)
	settled(t, nodes, "after one more restart", "/late[941100] /plain[941100] /split[941100,941160]")
}

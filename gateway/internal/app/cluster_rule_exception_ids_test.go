//go:build !release

package app_test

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
	"github.com/deutschland-schild/schild/gateway/internal/app"
)

// exceptionsOf lists the rule exceptions of a gateway as one text.
func exceptionsOf(g *groupNode) string {
	var out []string
	for _, x := range g.h.App.RuleExceptions() {
		out = append(out, fmt.Sprintf("%d:%s%s[%s]", x.ID, x.Website, x.Path, strings.Join(x.Rules, ",")))
	}
	sort.Strings(out)
	return strings.Join(out, " ")
}

func exceptionText(x contractapi.RuleException) string {
	return fmt.Sprintf("%d:%s%s[%s]", x.ID, x.Website, x.Path, strings.Join(x.Rules, ","))
}

// exceptionEntryKey is the key of an exception in cluster.db (table
// replaced).
func exceptionEntryKey(id int) string {
	return fmt.Sprintf("settings/%s [%d]", app.RuleExceptionsKey, id)
}

// storedExceptions is the stored list of a gateway with its entries in the
// order of their ids, every field as stored.
func storedExceptions(g *groupNode) string {
	var list []contractapi.RuleException
	if err := json.Unmarshal([]byte(kvOf(g, app.RuleExceptionsKey)), &list); err != nil {
		return "unreadable"
	}
	sort.Slice(list, func(i, j int) bool { return list[i].ID < list[j].ID })
	out, _ := json.Marshal(list)
	return string(out)
}

// replacedRows counts the rows of a key in cluster.db (table replaced).
func replacedRows(t *testing.T, g *groupNode, key string) (n int) {
	t.Helper()
	db, err := sql.Open("sqlite", "file:"+filepath.Join(g.clusterDir(), "cluster.db")+"?mode=ro")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := db.QueryRow(`SELECT count(*) FROM replaced WHERE k = ?`, key).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// setAtTheSameMoment sets one rule exception on each gateway while neither
// hears of the other: both have stored theirs, then both hand it to the
// group, then each takes what the other handed over. first names the
// gateway that hands over first.
func setAtTheSameMoment(t *testing.T, a, b *groupNode, first *groupNode, ra, rb contractapi.ExceptionRequest) (x, y contractapi.RuleException) {
	t.Helper()
	ctx := context.Background()
	releaseA, releaseB := a.h.App.HoldRuleExceptionSync(), b.h.App.HoldRuleExceptionSync()
	released := false
	release := func() {
		if released {
			return
		}
		released = true
		if first == b {
			releaseB()
			releaseA()
		} else {
			releaseA()
			releaseB()
		}
	}
	defer release()
	x, err := a.h.App.CreateRuleException(ctx, ra)
	if err != nil {
		t.Fatal(err)
	}
	if y, err = b.h.App.CreateRuleException(ctx, rb); err != nil {
		t.Fatal(err)
	}
	// Each gateway holds its own and nothing else: the two were set at
	// the same moment.
	if got, want := exceptionsOf(a), exceptionText(x); got != want {
		t.Fatalf("web-1 holds %s before the two met, want %s", got, want)
	}
	if got, want := exceptionsOf(b), exceptionText(y); got != want {
		t.Fatalf("web-2 holds %s before the two met, want %s", got, want)
	}
	release()
	return x, y
}

// holdsOnBoth waits until both gateways list exactly want, looks that it
// stays so, and compares what they store and the record of every id.
func holdsOnBoth(t *testing.T, nodes []*groupNode, what, want string, ids ...int) {
	t.Helper()
	is := func(g *groupNode) bool { return exceptionsOf(g) == want }
	onBoth(t, nodes, app.RuleExceptionsKey, what+": the gateways do not list "+want, is)
	staysOnBoth(t, nodes, app.RuleExceptionsKey, what+": the gateways listed "+want, is)
	// The stored lists hold the same entries. Their order is the one each
	// gateway took them in, which the group does not share.
	onBoth(t, nodes, app.RuleExceptionsKey, what+": the gateways store different rule exceptions", func(g *groupNode) bool {
		return storedExceptions(g) != "unreadable" && storedExceptions(g) == storedExceptions(nodes[0])
	})
	sort.Ints(ids)
	stored := strings.Trim(fmt.Sprint(ids), "[]")
	for _, g := range nodes {
		if got := idsOf(g, app.RuleExceptionsKey); got != stored {
			t.Fatalf("%s: %s stores the rule exceptions %q, want %q", what, g.name, got, stored)
		}
	}
	for _, id := range ids {
		entry := fmt.Sprintf("[%d]", id)
		rec := recordOf(nodes[0], app.RuleExceptionsKey, entry)
		if rec == "none" {
			t.Fatalf("%s: %s holds no record of the rule exception %d", what, nodes[0].name, id)
		}
		for _, g := range nodes[1:] {
			if got := recordOf(g, app.RuleExceptionsKey, entry); got != rec {
				t.Fatalf("%s: the record of the rule exception %d is %s on %s and %s on %s", what, id, rec, nodes[0].name, got, g.name)
			}
		}
	}
}

// goneOnBoth removes an exception on one gateway and waits until no
// gateway lists, stores or holds a record value of it.
func goneOnBoth(t *testing.T, nodes []*groupNode, on *groupNode, id int) {
	t.Helper()
	if ok, err := on.h.App.RemoveRuleException(context.Background(), id, nil); err != nil || !ok {
		t.Fatalf("%s did not remove the rule exception %d: %v %v", on.name, id, ok, err)
	}
	none := func(g *groupNode) bool { return exceptionsOf(g) == "" && idsOf(g, app.RuleExceptionsKey) == "" }
	onBoth(t, nodes, app.RuleExceptionsKey, fmt.Sprintf("the rule exception %d removed on %s is not gone on both gateways", id, on.name), none)
	staysOnBoth(t, nodes, app.RuleExceptionsKey, "both gateways held no rule exception", none)
	for _, g := range nodes {
		if v, _ := g.h.App.SharedEntryRecord(app.RuleExceptionsKey, fmt.Sprintf("[%d]", id)); v != "" {
			t.Fatalf("%s holds a record of the removed rule exception %d that still says %s", g.name, id, v)
		}
	}
}

// Two gateways set two different rule exceptions at the same moment: both
// stay, on both gateways. Each gateway derives the id from the exception,
// and the two differ. With the lowest free id both took 1900000 and one
// exception replaced the other.
func TestGroupKeepsTwoRuleExceptionsSetAtTheSameMoment(t *testing.T) {
	// Not parallel: an exception needs a website with host names, and the
	// harness sets the environment for a Caddyfile.
	a, b := websitesPair(t)
	nodes := []*groupNode{a, b}
	x, y := setAtTheSameMoment(t, a, b, a,
		contractapi.ExceptionRequest{Website: "a.example", Path: "/admin", Target: "ARGS:html", Repository: "crs", Rules: []string{"941100"}, Reason: "editor"},
		contractapi.ExceptionRequest{Website: "b.example", Path: "/cms", Target: "ARGS:body", Repository: "crs", Rules: []string{"942100"}, Reason: "import"})
	// The ids come from the requests alone, so they are the same in every run.
	if x.ID != 1918182 || y.ID != 1922575 {
		t.Fatalf("ids %d and %d, want 1918182 and 1922575", x.ID, y.ID)
	}
	want := []string{exceptionText(x), exceptionText(y)}
	sort.Strings(want)
	holdsOnBoth(t, nodes, "two rule exceptions set at the same moment", strings.Join(want, " "), x.ID, y.ID)
	for _, g := range nodes {
		for _, id := range []int{x.ID, y.ID} {
			if n := replacedRows(t, g, exceptionEntryKey(id)); n != 0 {
				t.Fatalf("%s kept %d copies of the rule exception %d in cluster.db, and both stand", g.name, n, id)
			}
		}
	}
}

// The same rule exception set on two gateways at the same moment is one
// exception: one id, one entry and one record on both gateways. Nothing is
// kept in cluster.db, because nothing is lost. A second request is answered
// with that id on both, and a removal on either gateway removes it on both.
// With a random id the two stood under two ids, each gateway answered with
// its own, and a removal left the other in force.
func TestGroupHoldsTheSameRuleExceptionOnce(t *testing.T) {
	// The names are parts of the paths of the test: letters and dashes only.
	for _, c := range []struct{ name, first, removeOn string }{
		{"first-web-1", "web-1", "web-1"},
		{"first-web-2", "web-2", "web-2"},
	} {
		t.Run(c.name, func(t *testing.T) {
			a, b := websitesPair(t)
			nodes := []*groupNode{a, b}
			by := map[string]*groupNode{"web-1": a, "web-2": b}
			req := contractapi.ExceptionRequest{Website: "a.example", Path: "/admin", Target: "ARGS:html", Repository: "crs", Rules: []string{"941160", "941100"}, Reason: "editor"}
			other := req
			other.Rules, other.Reason = []string{"941100", "941160"}, "the same, asked on the other gateway"
			x, y := setAtTheSameMoment(t, a, b, by[c.first], req, other)
			if x.ID != y.ID {
				t.Fatalf("the same rule exception took the ids %d and %d", x.ID, y.ID)
			}
			holdsOnBoth(t, nodes, "the same rule exception set on both gateways", exceptionText(x), x.ID)
			// One of the two reasons stands, the same on both.
			ra, rb := a.h.App.RuleExceptions()[0], b.h.App.RuleExceptions()[0]
			if ra.Reason != rb.Reason || ra.Created != rb.Created || (ra.Reason != req.Reason && ra.Reason != other.Reason) {
				t.Fatalf("web-1 holds the reason %q of %s, web-2 %q of %s", ra.Reason, ra.Created, rb.Reason, rb.Created)
			}
			for _, g := range nodes {
				if n := replacedRows(t, g, exceptionEntryKey(x.ID)); n != 0 {
					t.Fatalf("%s kept %d copies in cluster.db of an exception that stands", g.name, n)
				}
				again, err := g.h.App.CreateRuleException(context.Background(), req)
				if err != nil || again.ID != x.ID {
					t.Fatalf("%s answers the same request with id %d (%v), want %d", g.name, again.ID, err, x.ID)
				}
			}
			holdsOnBoth(t, nodes, "after the same request again", exceptionText(x), x.ID)
			goneOnBoth(t, nodes, by[c.removeOn], x.ID)
		})
	}
}

// Two different rule exceptions take the same id on two gateways at the
// same moment (one of 100000 cases): one stands on both gateways, and the
// gateway that set the other keeps it in cluster.db (table replaced), once.
// That holds whatever makes the two different. With the same website, path,
// target and repository and other rules, the one that lost was gone
// without a copy.
func TestGroupKeepsARuleExceptionAnotherReplaced(t *testing.T) {
	admin := contractapi.ExceptionRequest{Website: "a.example", Path: "/admin", Target: "ARGS:html", Repository: "crs", Rules: []string{"941100"}, Reason: "editor"}
	cms := contractapi.ExceptionRequest{Website: "b.example", Path: "/cms", Target: "ARGS:body", Repository: "crs", Rules: []string{"942100"}, Reason: "import"}
	otherRule := admin
	otherRule.Rules, otherRule.Reason = []string{"942100"}, "import"
	for _, c := range []struct {
		name, first string
		ra, rb      contractapi.ExceptionRequest
	}{
		{"other-scope", "web-1", admin, cms},
		{"same-scope-first-web-1", "web-1", admin, otherRule},
		{"same-scope-first-web-2", "web-2", admin, otherRule},
	} {
		t.Run(c.name, func(t *testing.T) {
			a, b := websitesPair(t)
			nodes := []*groupNode{a, b}
			app.DrawExceptionID(t, 4711)
			const id = contractapi.ExceptionIDMin + 4711
			x, y := setAtTheSameMoment(t, a, b, map[string]*groupNode{"web-1": a, "web-2": b}[c.first], c.ra, c.rb)
			if x.ID != id || y.ID != id {
				t.Fatalf("ids %d and %d, want %d for both", x.ID, y.ID, id)
			}
			one := func(g *groupNode) bool {
				got := exceptionsOf(g)
				return got == exceptionText(x) || got == exceptionText(y)
			}
			onBoth(t, nodes, app.RuleExceptionsKey, "the gateways do not hold one of the two rule exceptions", func(g *groupNode) bool { return one(g) && exceptionsOf(g) == exceptionsOf(a) })
			stands, lost, winner, loser := x, y, a, b
			if exceptionsOf(a) == exceptionText(y) {
				stands, lost, winner, loser = y, x, b, a
			}
			holdsOnBoth(t, nodes, "two rule exceptions with the same id", exceptionText(stands), id)

			// The exception that is gone, on the gateway that set it.
			var kept contractapi.RuleException
			loser.h.WaitFor(loser.name+" kept the rule exception it gave up in cluster.db", func() bool {
				raw, ok := replacedKeys(t, loser)[exceptionEntryKey(id)]
				return ok && json.Unmarshal(raw, &kept) == nil
			})
			if exceptionText(kept) != exceptionText(lost) || kept.Target != lost.Target || kept.Repository != lost.Repository || kept.Reason != lost.Reason || kept.Created != lost.Created {
				t.Fatalf("%s kept %+v, it set %+v", loser.name, kept, lost)
			}
			if n := replacedRows(t, loser, exceptionEntryKey(id)); n != 1 {
				t.Fatalf("%s kept %d copies of the rule exception it gave up, want 1", loser.name, n)
			}
			if n := replacedRows(t, winner, exceptionEntryKey(id)); n != 0 {
				t.Fatalf("%s kept %d copies of an exception in cluster.db, and its own stands", winner.name, n)
			}

			// Set again, the one that lost takes the next id and both stand.
			again, err := loser.h.App.CreateRuleException(context.Background(), map[*groupNode]contractapi.ExceptionRequest{a: c.ra, b: c.rb}[loser])
			if err != nil || again.ID != id+1 {
				t.Fatalf("%s set its rule exception again with id %d (%v), want %d", loser.name, again.ID, err, id+1)
			}
			want := []string{exceptionText(stands), exceptionText(again)}
			sort.Strings(want)
			holdsOnBoth(t, nodes, "the rule exception that lost, set again", strings.Join(want, " "), id, id+1)
		})
	}
}

// A change of a rule exception and the same exception set again are no
// loss: a gateway that takes them keeps nothing in cluster.db. One gateway
// takes a rule out, the other removes the exception and sets it again.
func TestGroupKeepsNothingOfAChangedRuleException(t *testing.T) {
	a, b := websitesPair(t)
	nodes := []*groupNode{a, b}
	ctx := context.Background()
	req := contractapi.ExceptionRequest{Website: "a.example", Path: "/admin", Target: "ARGS:html", Repository: "crs", Rules: []string{"941100", "941160"}, Reason: "editor"}
	x, err := a.h.App.CreateRuleException(ctx, req)
	if err != nil {
		t.Fatal(err)
	}
	holdsOnBoth(t, nodes, "a rule exception set on web-1", exceptionText(x), x.ID)

	if ok, err := b.h.App.RemoveRuleException(ctx, x.ID, []string{"941160"}); err != nil || !ok {
		t.Fatalf("web-2 did not take a rule out: %v %v", ok, err)
	}
	changed := x
	changed.Rules = []string{"941100"}
	holdsOnBoth(t, nodes, "a rule taken out on web-2", exceptionText(changed), x.ID)

	// Removed and set again on web-1 while web-2 does not listen: web-2
	// still holds the changed one when it takes what web-1 handed over.
	entry := fmt.Sprintf("[%d]", x.ID)
	before := recordOf(a, app.RuleExceptionsKey, entry)
	release := b.h.App.HoldRuleExceptionSync()
	if ok, err := a.h.App.RemoveRuleException(ctx, x.ID, nil); err != nil || !ok {
		release()
		t.Fatalf("web-1 did not remove the rule exception: %v %v", ok, err)
	}
	a.h.WaitFor("web-1 handed the removal over", func() bool {
		v, _ := a.h.App.SharedEntryRecord(app.RuleExceptionsKey, entry)
		return v == "" && recordOf(a, app.RuleExceptionsKey, entry) != before
	})
	again, err := a.h.App.CreateRuleException(ctx, req)
	if err != nil || again.ID != x.ID {
		release()
		t.Fatalf("web-1 set the rule exception again with id %d (%v), want %d", again.ID, err, x.ID)
	}
	a.h.WaitFor("web-1 handed the new exception over", func() bool {
		v, _ := a.h.App.SharedEntryRecord(app.RuleExceptionsKey, entry)
		return v != ""
	})
	if got := exceptionsOf(b); got != exceptionText(changed) {
		release()
		t.Fatalf("web-2 holds %s while it does not listen, want %s", got, exceptionText(changed))
	}
	release()
	holdsOnBoth(t, nodes, "the rule exception removed and set again on web-1", exceptionText(again), x.ID)
	for _, g := range nodes {
		if n := replacedRows(t, g, exceptionEntryKey(x.ID)); n != 0 {
			t.Fatalf("%s kept %d copies in cluster.db, and nothing was lost", g.name, n)
		}
	}
	goneOnBoth(t, nodes, b, x.ID)
}

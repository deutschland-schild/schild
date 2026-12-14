//go:build !release

package app_test

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"testing"
	"time"

	contractapi "github.com/deutschland-schild/schild/contract/agentapi"
	"github.com/deutschland-schild/schild/gateway/internal/app"
)

// exceptionsOf lists the rule exceptions of a gateway as one text.
func exceptionsOf(g *groupNode) string {
	var out []string
	for _, x := range g.h.App.RuleExceptions() {
		out = append(out, fmt.Sprintf("%d:%s%s", x.ID, x.Website, x.Path))
	}
	sort.Strings(out)
	return strings.Join(out, " ")
}

// setTwoExceptions sets one rule exception on each gateway, the second
// before the first reached the other gateway.
func setTwoExceptions(t *testing.T, a, b *groupNode) (x, y contractapi.RuleException) {
	t.Helper()
	ctx := context.Background()
	x, err := a.h.App.CreateRuleException(ctx, contractapi.ExceptionRequest{Website: "a.example", Path: "/admin", Target: "ARGS:html", Repository: "crs", Rules: []string{"941100"}, Reason: "editor"})
	if err != nil {
		t.Fatal(err)
	}
	if got := exceptionsOf(b); got != "" {
		t.Fatalf("web-2 holds %s before it set its own: the two were not set at the same moment", got)
	}
	y, err = b.h.App.CreateRuleException(ctx, contractapi.ExceptionRequest{Website: "b.example", Path: "/cms", Target: "ARGS:body", Repository: "crs", Rules: []string{"942100"}, Reason: "import"})
	if err != nil {
		t.Fatal(err)
	}
	return x, y
}

// Two gateways set two different rule exceptions at the same moment: both
// stay, on both gateways. Each gateway picks the id of its exception on its
// own, and the group holds one entry per id; with the lowest free id both
// took 1900000 and one exception replaced the other.
func TestGroupKeepsTwoRuleExceptionsSetAtTheSameMoment(t *testing.T) {
	// Not parallel: an exception needs a website with host names, and the
	// harness sets the environment for a Caddyfile.
	a, b := websitesPair(t)
	nodes := []*groupNode{a, b}
	x, y := setTwoExceptions(t, a, b)
	if x.ID == y.ID {
		// With random ids this is one of 100000 runs, and
		// TestGroupLogsARuleExceptionAnotherReplaced says what happens then.
		t.Fatalf("both gateways took id %d for their rule exception, one replaces the other", x.ID)
	}
	want := fmt.Sprintf("%d:a.example/admin %d:b.example/cms", x.ID, y.ID)
	if x.ID > y.ID {
		want = fmt.Sprintf("%d:b.example/cms %d:a.example/admin", y.ID, x.ID)
	}
	both := func(g *groupNode) bool { return exceptionsOf(g) == want }
	onBoth(t, nodes, app.RuleExceptionsKey, "one of two rule exceptions set at the same moment is gone", both)
	staysOnBoth(t, nodes, app.RuleExceptionsKey, "both gateways held both rule exceptions", both)
	// The stored lists hold the same two entries. Their order is the one
	// each gateway took them in, which the group does not share.
	ids := fmt.Sprintf("%d %d", min(x.ID, y.ID), max(x.ID, y.ID))
	for _, g := range nodes {
		if got := idsOf(g, app.RuleExceptionsKey); got != ids {
			t.Fatalf("%s stores the rule exceptions %s, want %s", g.name, got, ids)
		}
	}
}

// Two gateways draw the same id for two different rule exceptions at the
// same moment: one exception stands on both gateways, and the gateway that
// set the other one keeps it in cluster.db (table replaced) and says so.
func TestGroupLogsARuleExceptionAnotherReplaced(t *testing.T) {
	a, b := websitesPair(t)
	nodes := []*groupNode{a, b}
	app.DrawExceptionID(t, 4711)
	x, y := setTwoExceptions(t, a, b)
	const id = contractapi.ExceptionIDMin + 4711
	if x.ID != id || y.ID != id {
		t.Fatalf("ids %d and %d, want %d for both", x.ID, y.ID, id)
	}
	one := func(g *groupNode) bool {
		got := exceptionsOf(g)
		return got == exceptionsOf(a) && (got == fmt.Sprintf("%d:a.example/admin", id) || got == fmt.Sprintf("%d:b.example/cms", id))
	}
	deadline := time.Now().Add(10 * time.Second)
	for !(one(a) && one(b)) && time.Now().Before(deadline) {
		time.Sleep(25 * time.Millisecond)
	}
	if !(one(a) && one(b)) {
		t.Fatalf("the gateways do not hold the same one rule exception:\nweb-1 holds %s\nweb-2 holds %s", exceptionsOf(a), exceptionsOf(b))
	}
	sameStored(t, nodes, app.RuleExceptionsKey, "after two exceptions with the same id")

	// The exception that is gone, on the gateway that set it.
	loser, lost := a, x
	if strings.HasSuffix(exceptionsOf(a), "a.example/admin") {
		loser, lost = b, y
	}
	key := fmt.Sprintf("settings/%s [%d]", app.RuleExceptionsKey, id)
	var kept contractapi.RuleException
	loser.h.WaitFor(loser.name+" kept the rule exception it gave up in cluster.db", func() bool {
		raw, ok := replacedKeys(t, loser)[key]
		return ok && json.Unmarshal(raw, &kept) == nil
	})
	if kept.Website != lost.Website || kept.Path != lost.Path || kept.Target != lost.Target || strings.Join(kept.Rules, ",") != strings.Join(lost.Rules, ",") {
		t.Fatalf("%s kept %+v, it set %+v", loser.name, kept, lost)
	}
	winner := a
	if loser == a {
		winner = b
	}
	if _, ok := replacedKeys(t, winner)[key]; ok {
		t.Fatalf("%s kept an exception in cluster.db, and its own stands", winner.name)
	}
}

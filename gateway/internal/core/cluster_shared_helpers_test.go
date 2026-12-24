//go:build !release

package core_test

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"testing"
	"time"

	contract "github.com/deutschland-schild/schild/contract/cluster"
	"github.com/deutschland-schild/schild/gateway/internal/apptest"
)

// The group tests of the shared things (contracts/cluster.md section 5,
// "settings, access, logins") follow one pattern: a thing is set on one
// gateway, changed and removed there, down to its last entry, and set again
// on the other, and each step has to hold on both. The steps of one thing
// share one group, since a group takes seconds to start.

// onBoth waits until cond holds on every node and fails with what the nodes
// hold of key. The wait is shorter than the 30 s after which a node repairs
// a difference (contracts/cluster.md section 14): a step that only holds
// after a repair did not hold.
func onBoth(t *testing.T, nodes []*groupNode, key, what string, cond func(g *groupNode) bool) {
	t.Helper()
	all := func() bool {
		for _, g := range nodes {
			if !cond(g) {
				return false
			}
		}
		return true
	}
	deadline := time.Now().Add(15 * time.Second)
	for !all() && time.Now().Before(deadline) {
		time.Sleep(25 * time.Millisecond)
	}
	if !all() {
		msg := what
		for _, g := range nodes {
			msg += "\n" + g.name + " stores: " + kvOf(g, key)
		}
		t.Fatal(msg)
	}
}

// sameStored waits until every node stores the same value of a key, as JSON:
// two gateways that hold the same records hold the same entries (section
// 14, "State"), so neither names a difference to the other.
func sameStored(t *testing.T, nodes []*groupNode, key, when string) {
	t.Helper()
	onBoth(t, nodes, key, "the gateways store different values of "+key+" "+when, func(g *groupNode) bool {
		return sameJSON(kvOf(g, key), kvOf(nodes[0], key))
	})
}

// staysOnBoth looks again for a while: nothing that is still on its way (a
// removal, the entry of an empty map) takes the step back.
func staysOnBoth(t *testing.T, nodes []*groupNode, key, what string, cond func(g *groupNode) bool) {
	t.Helper()
	deadline := time.Now().Add(1500 * time.Millisecond)
	for time.Now().Before(deadline) {
		for _, g := range nodes {
			if !cond(g) {
				msg := what + ", and it did not stay so"
				for _, g := range nodes {
					msg += "\n" + g.name + " stores: " + kvOf(g, key)
				}
				t.Fatal(msg)
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// recordOf names the record that is the state of an entry of a key of the
// store: the gateway that wrote it and its number there.
func recordOf(g *groupNode, key, entry string) string {
	g.h.T.Helper()
	rec, err := nodeOf(g.h).Get(contract.ClassSettings, contract.EntryID(key, entry))
	if err != nil {
		g.h.T.Fatalf("%s does not read the record of %s %s: %v", g.name, key, entry, err)
	}
	if rec == nil {
		return "none"
	}
	return fmt.Sprintf("%s/%d", rec.Origin, rec.Seq)
}

// websitesPair: two gateways in one group that serve three websites
// (a.example, b.example, c.example), for what is set per website and for
// what needs a website with host names.
func websitesPair(t *testing.T) (a, b *groupNode) {
	t.Helper()
	nodes := newGroup(t, "web-1", "web-2")
	a, b = nodes[0], nodes[1]
	start := func(g *groupNode) {
		g.h = apptest.New(t, apptest.Options{Dir: g.dir, Caddyfile: threeWebsites, ModuleSettings: g.moduleSettings()})
		if nodeOf(g.h) == nil {
			t.Fatalf("%s: no cluster node", g.name)
		}
	}
	start(a)
	a.h.WaitFor("the mesh of web-1 listens", func() bool { return nodeOf(a.h).Addr() != "" })
	start(b)
	inService(t, a, b)
	return a, b
}

// idsOf returns the ids of a stored list, sorted, as one text; "" for no
// list and for an empty one. A value that is no list ends the test.
func idsOf(g *groupNode, key string) string {
	g.h.T.Helper()
	var list []struct {
		ID json.RawMessage `json:"id"`
	}
	if v := kvOf(g, key); v != "" {
		if err := json.Unmarshal([]byte(v), &list); err != nil {
			g.h.T.Fatalf("%s stores no list under %s: %v", g.name, key, err)
		}
	}
	ids := make([]string, 0, len(list))
	for _, it := range list {
		ids = append(ids, strings.Trim(string(it.ID), `"`))
	}
	sort.Strings(ids)
	return strings.Join(ids, " ")
}

// tableOf is a shared table of a gateway as the group cuts it into rows. A
// read that fails ends the test.
func tableOf(g *groupNode, table string) string {
	g.h.T.Helper()
	b, err := apptest.DatabaseOf(g.h.Gateway).DumpShared(context.Background(), table)
	if err != nil {
		g.h.T.Fatalf("%s does not read the table %s: %v", g.name, table, err)
	}
	return string(b)
}

// tableOnBoth is onBoth for a shared table.
func tableOnBoth(t *testing.T, nodes []*groupNode, table, what string, cond func(g *groupNode) bool) {
	t.Helper()
	all := func() bool {
		for _, g := range nodes {
			if !cond(g) {
				return false
			}
		}
		return true
	}
	deadline := time.Now().Add(15 * time.Second)
	for !all() && time.Now().Before(deadline) {
		time.Sleep(25 * time.Millisecond)
	}
	if !all() {
		msg := what
		for _, g := range nodes {
			msg += "\n" + g.name + " holds of " + table + ": " + tableOf(g, table)
		}
		t.Fatal(msg)
	}
}

// sameTable waits until every gateway holds the same rows of a table.
func sameTable(t *testing.T, nodes []*groupNode, table, when string) {
	t.Helper()
	tableOnBoth(t, nodes, table, "the gateways hold different rows of "+table+" "+when, func(g *groupNode) bool {
		return tableOf(g, table) == tableOf(nodes[0], table)
	})
}

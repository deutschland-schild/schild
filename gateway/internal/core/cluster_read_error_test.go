//go:build !release

package core_test

import (
	"context"
	"testing"
	"time"

	contract "github.com/deutschland-schild/schild/contract/cluster"
	"github.com/deutschland-schild/schild/gateway/internal/apptest"
	"github.com/deutschland-schild/schild/gateway/internal/core"
)

// A gateway holds a note of an entry that names an older value than the
// record of the group, as a record leaves it that lost before the loop came
// to it. The loop looks the record up before it applies a note, and that
// lookup fails once. The entry waits for the next round. Applied on trust,
// the note put the old value over the one the group holds, and the gateway
// noted the old value as in step.
func TestAnEntryWhoseRecordIsNotReadWaits(t *testing.T) {
	core.Parallel(t)
	a, b := pair(t)
	inService(t, a, b)
	nodes := []*groupNode{a, b}
	const key, entry, value = "read_error_v1", `o["a"]`, `{"a":3}`
	if err := apptest.DatabaseOf(a.h.Gateway).Put(context.Background(), key, []byte(value)); err != nil {
		t.Fatal(err)
	}
	onBoth(t, nodes, key, "the value is not on both gateways", func(g *groupNode) bool { return kvOf(g, key) == value })
	b.h.WaitFor("web-2 has nothing left to take", func() bool { return stateOf(b.h).SharedWork("settings/"+key) == 0 })

	failed := stateOf(b.h).FailEntryLookups("settings/"+key, entry, 1)
	stateOf(b.h).NoteSharedEntry(key, entry, []byte("2"))
	b.h.WaitFor("web-2 looked the record up, and again", func() bool {
		return failed() == 1 && stateOf(b.h).SharedWork("settings/"+key) == 0
	})
	staysOnBoth(t, nodes, key, "a note of an old value was applied without the record", func(g *groupNode) bool { return kvOf(g, key) == value })
	if v, _ := stateOf(b.h).SharedEntryRecord(key, entry); v != "3" {
		t.Errorf("the record of the entry says %s", v)
	}
	if n := stateOf(b.h).StateRepairs(); n != 0 {
		t.Errorf("web-2 needed %d repairs", n)
	}
}

// One place of an object is a plain value in one record and entries in
// others, when two gateways wrote it in two shapes (contracts/cluster.md
// section 5). Through the sync: the entries win on both gateways while one
// is left, the removal of one entry leaves the entry next to it, and with
// the removal of the last entry a gateway looks the record of the plain
// value up and puts in what it says.
func TestEntriesWinOverAPlainValueThroughTheSync(t *testing.T) {
	core.Parallel(t)
	a, b := pair(t)
	inService(t, a, b)
	nodes := []*groupNode{a, b}
	ctx := context.Background()
	const key, place = "shape_sync_v1", `["p"]`
	for _, g := range nodes {
		stateOf(g.h).ShareObject(key, 2)
	}
	put := func(v string) {
		t.Helper()
		if err := apptest.DatabaseOf(a.h.Gateway).Put(ctx, key, []byte(v)); err != nil {
			t.Fatal(err)
		}
	}
	holds := func(what, want string) {
		t.Helper()
		onBoth(t, nodes, key, what, func(g *groupNode) bool { return sameJSON(kvOf(g, key), want) })
		for _, g := range nodes {
			g.h.WaitFor(g.name+" has nothing left to take", func() bool { return stateOf(g.h).SharedWork("settings/"+key) == 0 })
		}
		staysOnBoth(t, nodes, key, what, func(g *groupNode) bool { return sameJSON(kvOf(g, key), want) })
	}
	put(`{"p":{"a":1,"b":2}}`)
	holds("the entries are not on both gateways", `{"p":{"a":1,"b":2}}`)

	// The record of a gateway that held a plain value at the place.
	if _, err := nodeOf(a.h).Publish(contract.ClassSettings, contract.EntryID(key, place), contract.NewValue(place, []byte(`7`), a.name), false, time.Time{}); err != nil {
		t.Fatal(err)
	}
	b.h.WaitFor("web-2 took the record of the plain value", func() bool {
		v, _ := stateOf(b.h).SharedEntryRecord(key, place)
		return v == "7"
	})
	holds("the plain value replaced the entries", `{"p":{"a":1,"b":2}}`)

	put(`{"p":{"b":2}}`)
	holds("the removal of one entry did not leave the entry next to it", `{"p":{"b":2}}`)

	// The last entry goes. web-1 stores the plain value itself, which is
	// what the record says, so it publishes the removal and nothing else.
	// web-2 gets the plain value from the record it looks up.
	record := recordOf(b, key, place)
	put(`{"p":7}`)
	holds("the plain value did not take effect after the last entry", `{"p":7}`)
	for _, g := range nodes {
		if got := recordOf(g, key, place); got != record {
			t.Errorf("%s: the record of the plain value is %s, it was %s: the value came with a new record, not from the lookup", g.name, got, record)
		}
	}
	if n := stateOf(b.h).StateRepairs(); n != 0 {
		t.Errorf("web-2 needed %d repairs", n)
	}
}

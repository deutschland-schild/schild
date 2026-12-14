package cluster

import (
	"errors"
	"testing"
	"time"

	contract "github.com/deutschland-schild/schild/contract/cluster"
)

// PublishNew writes the record of a thing only when the store holds none,
// a tombstone included: what a node held before it had a group is handed
// over that way, and must never replace what the group wrote of the thing.
func TestPublishNewWritesOnlyWhatTheGroupHasNoRecordOf(t *testing.T) {
	a := newTestNode(t, "web-1")
	inGroup(t, testSecret, a)
	a.start()

	rec, err := a.node.PublishNew(testClass, "fresh", block("fresh", time.Time{}))
	if err != nil || rec == nil {
		t.Fatalf("a thing without a record: %v", err)
	}
	if got := a.holds("fresh"); got != "block" {
		t.Fatalf("the record written: %q", got)
	}

	// A record of the thing is there: nothing is written.
	a.publishBlock("held")
	before, _ := a.node.Get(testClass, "held")
	if _, err := a.node.PublishNew(testClass, "held", block("other", time.Time{})); !errors.Is(err, ErrHeld) {
		t.Fatalf("a thing with a record: %v, want ErrHeld", err)
	}
	if after, _ := a.node.Get(testClass, "held"); after == nil || after.Seq != before.Seq {
		t.Fatal("the record held was replaced")
	}

	// A tombstone is a record too: the group removed the thing.
	if _, err := a.node.Publish(testClass, "held", lift("web-1"), true, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if _, err := a.node.PublishNew(testClass, "held", block("other", time.Time{})); !errors.Is(err, ErrHeld) {
		t.Fatalf("a thing the group removed: %v, want ErrHeld", err)
	}
	if got := a.holds("held"); got != "lift" {
		t.Fatalf("the removal was replaced: %q", got)
	}
}

// A node that was away longer than a removal is remembered drops its
// records of the routes too: it may hold the record of a route the group
// removed, and no member would take that record back.
func TestStaleNodeDropsItsRouteRecords(t *testing.T) {
	now := time.Now()
	a := newTestNode(t, "web-1")
	inGroup(t, testSecret, a)
	open := func(at time.Time) *Node {
		n, err := Open(Options{Dir: a.dir, Listen: a.addr, Log: quiet(), Now: func() time.Time { return at }})
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	n := open(now)
	if _, err := n.Publish(contract.ClassRoutes, "shop", map[string]any{"id": "shop", "hosts": []string{"shop.example"}, "upstreams": []string{"http://127.0.0.1:9001"}}, false, time.Time{}); err != nil {
		t.Fatal(err)
	}
	n.noteInStep()
	n.Close()

	n = open(now.Add(EntryTombstoneKeep - time.Hour))
	if rec, _ := n.Get(contract.ClassRoutes, "shop"); rec == nil || n.Stale() {
		t.Fatal("a node that was away for less than the time dropped its route record")
	}
	n.Close()

	n = open(now.Add(EntryTombstoneKeep + time.Hour))
	defer n.Close()
	if !n.Stale() {
		t.Fatal("the node is not stale")
	}
	if rec, _ := n.Get(contract.ClassRoutes, "shop"); rec != nil {
		t.Fatal("a stale node kept the record of a route")
	}
}

// PublishRemoval writes a tombstone without data whose expires is measured
// from the clock of the record, not from the wall clock of the node. The
// reader of class routes measures it the same way (contract.DecodeRoute,
// contracts/cluster.md section 4a), so the removal is taken also when the
// hybrid clock of the node is days ahead of its wall clock: after the wall
// clock was set back.
func TestPublishRemovalMeasuresFromTheClockOfTheRecord(t *testing.T) {
	now := time.Now()
	a := newTestNode(t, "web-1")
	inGroup(t, testSecret, a)
	open := func(at time.Time) *Node {
		n, err := Open(Options{Dir: a.dir, Listen: a.addr, Log: quiet(), Now: func() time.Time { return at }})
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	route := map[string]any{"id": "shop", "hosts": []string{"shop.example"}, "upstreams": []string{"http://127.0.0.1:9001"}}

	n := open(now)
	set, err := n.Publish(contract.ClassRoutes, "shop", route, false, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	n.Close()

	// The wall clock is set back by three days: the clock of the next
	// record stays after the record held.
	back := now.Add(-3 * 24 * time.Hour)
	n = open(back)
	defer n.Close()
	gone, err := n.PublishRemoval(contract.ClassRoutes, "shop", contract.RouteTombstoneKeep)
	if err != nil {
		t.Fatal(err)
	}
	if gone.HLC <= set.HLC {
		t.Fatalf("the removal has the clock %d, not after the set at %d", gone.HLC, set.HLC)
	}
	if !gone.Deleted || gone.Data != "" {
		t.Fatalf("the removal: deleted %v, data %q", gone.Deleted, gone.Data)
	}
	if want := contract.TimeText(contract.HLCTime(gone.HLC).Add(contract.RouteTombstoneKeep)); gone.Expires != want {
		t.Fatalf("expires %s, want %s: 30 days after the clock of the record", gone.Expires, want)
	}
	if rt, err := contract.DecodeRoute(gone); err != nil || rt != nil {
		t.Fatalf("the reader refuses the removal: %v", err)
	}
	// What the wall clock would have given is refused by the reader.
	wall := *gone
	wall.Expires = contract.TimeText(back.Add(contract.RouteTombstoneKeep))
	if _, err := contract.DecodeRoute(&wall); err == nil {
		t.Fatal("a removal whose expires is 30 days after a wall clock three days behind passes the reader: the test does not test")
	}
	if EntryTombstoneKeep != contract.RouteTombstoneKeep {
		t.Fatalf("a removed route is remembered for %s, a node is stale after %s", contract.RouteTombstoneKeep, EntryTombstoneKeep)
	}
}

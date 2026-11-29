package cluster

import (
	"encoding/json"
	"fmt"
	"testing"
	"time"
)

// A record a member sends that the node came by while its call waited does
// not keep the node from that member's next record. A node's own write comes
// back from every member that took it, and in a group of three a record
// comes from its writer and again from the member that hands it on; after
// each of them the node waited a second before it asked that member again.
// So a block set on one node and released on another a moment later ended a
// second late on the node that set it.
//
// The pause is a minute here: a node that pauses misses the wait below,
// however slow the machine.
func TestRecordGotMeanwhileDoesNotDelayTheNextOne(t *testing.T) {
	a, b, c := threeNodes(t)
	for _, n := range []*testNode{a, b, c} {
		waitFor(t, n.name+" is in step", func() bool { return n.node.Synced() })
	}
	notAppliedPauseNS.Store(int64(time.Minute))
	t.Cleanup(func() { notAppliedPauseNS.Store(int64(time.Second)) })
	for i := 0; i < 5; i++ {
		set, released := fmt.Sprintf("203.0.113.%d", 10+i), fmt.Sprintf("203.0.113.%d", 20+i)
		a.publishBlock(set)
		for _, n := range []*testNode{b, c} {
			waitFor(t, n.name+" holds the record of web-1", func() bool { return n.holds(set) == "block" })
		}
		// The record of web-1 is on its way back to web-1, and to web-2 and
		// web-3 once more from each other.
		time.Sleep(100 * time.Millisecond)
		b.publishBlock(released)
		for _, n := range []*testNode{a, c} {
			waitFor(t, n.name+" holds the record web-2 wrote a moment later", func() bool { return n.holds(released) == "block" })
		}
	}
}

// What needs no pause is an answer that crossed the node's own progress,
// nothing else: a member that sends a record again that the call asked
// beyond, or one the node's vector does not reach, is paused for as before.
func TestGotMeanwhile(t *testing.T) {
	a := newTestNode(t, "web-1")
	inGroup(t, testSecret, a)
	a.start()
	a.publishBlock("203.0.113.1")
	a.publishBlock("203.0.113.2")
	id := a.node.ID()
	now, err := a.node.vectorNow()
	if err != nil {
		t.Fatal(err)
	}
	last := now[id]
	rec := func(origin string, seq uint64) json.RawMessage {
		return json.RawMessage(fmt.Sprintf(`{"origin":%q,"seq":%d}`, origin, seq))
	}
	for _, tc := range []struct {
		name  string
		raws  []json.RawMessage
		asked uint64
		want  bool
	}{
		{"written after the call left", []json.RawMessage{rec(id, last)}, last - 1, true},
		{"both written after the call left", []json.RawMessage{rec(id, last-1), rec(id, last)}, last - 2, true},
		{"sent again although the call asked beyond it", []json.RawMessage{rec(id, last)}, last, false},
		{"beyond the vector of the node", []json.RawMessage{rec(id, last+1)}, last - 1, false},
		{"one of two beyond the vector of the node", []json.RawMessage{rec(id, last), rec(id, last+1)}, last - 1, false},
		{"an origin the node holds nothing of", []json.RawMessage{rec("n-unknown", 1)}, last - 1, false},
		{"no record", []json.RawMessage{json.RawMessage(`"x"`)}, last - 1, false},
		{"no origin", []json.RawMessage{rec("", last)}, last - 1, false},
	} {
		if got := a.node.gotMeanwhile(tc.raws, map[string]uint64{id: tc.asked}); got != tc.want {
			t.Errorf("%s: %v, want %v", tc.name, got, tc.want)
		}
	}
}

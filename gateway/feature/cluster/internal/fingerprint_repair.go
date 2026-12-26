package internal

import (
	"context"

	contract "github.com/deutschland-schild/schild/contract/cluster"
)

// thingRepair carries the state of one repairThing call: what the node
// holds of the thing, the group's records and the marks of what it brought
// in step.
type thingRepair struct {
	state   *ClusterState
	t       sharedThing
	local   map[string][]byte
	marks   map[string]string
	seen    map[string]bool
	changed bool
}

// queue notes that the next round has to apply p for entry k of the thing.
// An entry that is already queued keeps what the loop took: another node
// may have changed it since.
func (r *thingRepair) queue(k string, p pendingEntry) {
	key := r.t.key()
	pending := r.state.sharedPending[key]
	if pending == nil {
		pending = map[string]pendingEntry{}
		r.state.sharedPending[key] = pending
	}
	if _, queued := pending[k]; !queued {
		pending[k] = p
	}
}

// repairEntry compares one record of the group's state with what this node
// holds of the entry. It notes the group's value when the two differ,
// unless the entry changed here and has not left yet.
func (r *thingRepair) repairEntry(rec *contract.Record) {
	v, err := contract.DecodeValue(rec)
	if err != nil {
		return
	}
	r.seen[v.K] = true
	cur, here := r.local[v.K]
	mark, marked := r.marks[v.K]
	// Changed or removed here and not handed over yet: that stands.
	if (here && marked && !r.t.marked(v.K, mark, cur)) || (here && !marked) || (!here && marked) {
		return
	}
	if rec.Deleted {
		if here {
			r.queue(v.K, pendingEntry{node: v.Node})
		}
		return
	}
	val, _ := v.Bytes()
	if val == nil {
		val = []byte{}
	}
	if here && r.t.same(v.K, cur, val) {
		return
	}
	// The mark must not call the group's value "no news".
	if marked && r.t.marked(v.K, mark, val) {
		r.state.dropMark(r.t, v.K)
		r.changed = true
	}
	r.queue(v.K, pendingEntry{v: val, node: v.Node})
}

// repairGone hands over again every entry this node believes shared that
// the group does not hold at all.
func (r *thingRepair) repairGone() {
	for k, cur := range r.local {
		if !r.seen[k] && r.t.marked(k, r.marks[k], cur) {
			r.state.dropMark(r.t, k)
			r.changed = true
		}
	}
}

// repairThing notes, for one thing, every entry whose value on this node is
// not the group's although this node believes it is in step, so the next
// round applies the group's. Called with sharedMu held.
func (s *ClusterState) repairThing(ctx context.Context, t sharedThing) {
	blob, err := t.read(ctx)
	if err != nil {
		return
	}
	local, err := t.codec.split(blob)
	if err != nil {
		return
	}
	recs, err := s.node.State(t.class)
	if err != nil {
		return
	}
	r := &thingRepair{state: s, t: t, local: local, marks: s.marksOf(t), seen: map[string]bool{}}
	for _, rec := range recs {
		if thing, ok := contract.ThingOf(rec.Class, rec.ID); !ok || thing != t.id {
			continue
		}
		r.repairEntry(rec)
	}
	r.repairGone()
	if r.changed {
		s.saveMarks(t)
	}
}

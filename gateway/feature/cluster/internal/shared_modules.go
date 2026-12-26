package internal

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"time"

	contract "github.com/deutschland-schild/schild/contract/cluster"
	"github.com/deutschland-schild/schild/gateway/feature/storage/store"
	"github.com/deutschland-schild/schild/gateway/internal/lib/ratelog"
)

// A node shares what the modules of its build share, and nothing else. The records of
// everything else lie in cluster.db all the same: the node keeps them and hands them on, with
// the removals, so the group loses nothing when a module is in the build of a few nodes only.
//
// What such a module had stored on this node before it left the build is old from then on. When
// it comes back, an account in its table may have been deleted in the group long ago. So a
// thing that comes back is first made what the records of this node say, and is shared like any
// other only then. The records were kept in step meanwhile, so this needs no other node, and
// nothing old is handed over.

// markSharedThings is the note of what this node shares, or shared in an earlier build:
// "class/thing" -> how this node stands to it.
const markSharedThings = "shared_things"

const (
	// thingShared: shared by the build that ran last.
	thingShared = "shared"
	// thingLeft: its module left the build. The marks (marksOf) still say which entries were in
	// step then, so an entry with a mark and without a record was removed in the group.
	thingLeft = "left"
	// thingRenewed: the module is absent, and this node was away too long meanwhile
	// (Node.TakesGroupState). It dropped its marks and took all records anew, so every entry
	// without a record was removed in the group.
	thingRenewed = "renewed"
	// thingUnknown: as thingRenewed, but no other node had the records either. Also a thing
	// that is new to this node. The records decide when there are any. Otherwise nobody has
	// the thing, and this node hands its own over.
	thingUnknown = "unknown"
)

// returnedAloneWait is how long a node of a group that is new as a whole waits for the records
// of the others before it hands over a thing that came back.
var returnedAloneWait = 10 * time.Second

// lookAtModules compares what this build shares with what the last one did. It runs before the
// mesh, with sharedMu held.
func (s *ClusterState) lookAtModules() {
	node := s.node
	s.sharedNamed, s.sharedReturning, s.sharedKept = map[string]bool{}, map[string]string{}, map[string]bool{}
	for _, t := range s.shared {
		s.sharedNamed[t.key()] = true
	}
	s.sharedNotes = s.readSharedNotes()
	for thing, stands := range s.sharedNotes {
		if stands == thingShared && !s.sharedNamed[thing] {
			s.sharedNotes[thing], stands = thingLeft, thingLeft
			s.core.Log.Warn("cluster: this build has no module for something the group shares; this node keeps the records and hands them on", "thing", thing)
		}
		if stands != thingShared && node.Stale() {
			s.sharedNotes[thing] = thingUnknown // the marks and the records are gone (forgetShared)
		}
	}
	s.genericSeed()
	if s.sharedNotes == nil {
		return // never in step: this node enters its group with all it has
	}
	for _, t := range s.shared {
		stands, noted := s.sharedNotes[t.key()]
		if !noted && t.class == contract.ClassSettings && slices.Contains(s.genericNoted(), t.id) {
			continue // shared before as a key of the store
		}
		if !noted {
			stands = thingUnknown
		}
		if stands != thingShared {
			s.sharedReturning[t.key()] = stands
		}
	}
	s.saveSharedNotes()
}

// readSharedNotes reads the note of the last build. nil: this node was never in step.
func (s *ClusterState) readSharedNotes() map[string]string {
	notes := map[string]string{}
	raw := s.node.Mark(markSharedThings)
	switch {
	case raw != "":
		if err := json.Unmarshal([]byte(raw), &notes); err != nil || notes == nil {
			s.core.Log.Warn("cluster: the note of the shared things is not read, all of them count as new", "err", err)
			return map[string]string{}
		}
	case s.node.Mark(markInStep) != "" || s.node.Stale():
		// An earlier release shared all of these, whatever modules it had.
		for _, class := range sharedClasses {
			for _, thing := range contract.Things(class) {
				notes[class+"/"+thing] = thingShared
			}
		}
	default:
		return nil
	}
	return notes
}

// saveSharedNotes notes what this node shares by now.
func (s *ClusterState) saveSharedNotes() {
	if s.sharedNotes == nil {
		s.sharedNotes = map[string]string{}
	}
	for _, t := range s.shared {
		if _, waits := s.sharedReturning[t.key()]; !waits {
			s.sharedNotes[t.key()] = thingShared
		}
	}
	if s.node.TakesGroupState() {
		for thing, stands := range s.sharedNotes {
			if stands == thingUnknown && !s.sharedNamed[thing] {
				s.sharedNotes[thing] = thingRenewed
			}
		}
	}
	raw, err := json.Marshal(s.sharedNotes)
	if err == nil && string(raw) != s.node.Mark(markSharedThings) {
		err = s.node.SetMark(markSharedThings, string(raw))
	}
	if err != nil {
		s.core.Log.Warn("cluster: the note of the shared things is not written", "err", err)
	}
}

// takesThing reports whether this node puts entries of a thing in force. The records of every
// other thing are only kept. key is the key of an entry: a value that a module cuts into
// entries has other keys than one that is cut by its shape (autoCodec), and without the module
// nobody can put it together. Called with sharedMu held.
func (s *ClusterState) takesThing(class, thing, key string) bool {
	switch {
	case s.sharedNamed[class+"/"+thing]:
		return true
	case class == contract.ClassSettings && !s.keptSetting(thing):
		if key == "" || key[0] == autoObject || key[0] == autoList {
			return true
		}
		s.noteForeignSetting(thing)
	}
	s.sharedKept[class] = true
	return false
}

// noteForeignSetting notes a setting of a module that this node never had. It is no key of the
// store for this node from then on.
func (s *ClusterState) noteForeignSetting(thing string) {
	if s.sharedForeign == nil {
		s.sharedForeign = map[string]bool{}
	}
	s.sharedForeign[thing] = true
	delete(s.sharedGeneric, thing)
}

// keptSetting reports whether a setting belongs to a module this build lacks, so that it is no
// key of the store like any other.
func (s *ClusterState) keptSetting(thing string) bool {
	if s.sharedNamed[contract.ClassSettings+"/"+thing] {
		return false
	}
	_, noted := s.sharedNotes[contract.ClassSettings+"/"+thing]
	return noted || s.sharedForeign[thing] || slices.Contains(contract.Things(contract.ClassSettings), thing)
}

// lookAtRecords finds the things of absent modules among the records this node holds already.
func (s *ClusterState) lookAtRecords() {
	for _, class := range sharedClasses {
		recs, err := s.node.State(class)
		if err != nil {
			s.sharedKept[class] = true // look again with every fingerprint
			continue
		}
		for _, rec := range recs {
			if thing, ok := contract.ThingOf(rec.Class, rec.ID); ok && !(class == contract.ClassSettings && retiredSettings[thing]) {
				if v, err := contract.DecodeValue(rec); err == nil {
					s.takesThing(class, thing, v.K)
				}
			}
		}
	}
}

var sharedClasses = []string{contract.ClassSettings, contract.ClassAccess, contract.ClassLogins}

// keptEntries adds to lines what the group holds of the things of modules this build lacks, as
// a node with the module hashes it (computeStateLook). So the hashes of a class are the same on
// both, and a difference in the rest of the class still shows. Called with sharedMu held.
func (s *ClusterState) keptEntries(lines map[string][]string, unsettled map[string]bool) {
	for _, class := range sharedClasses {
		if !s.sharedKept[class] {
			continue
		}
		recs, err := s.node.State(class)
		if err != nil {
			unsettled[class] = true
			continue
		}
		things := map[string]map[string][]byte{}
		for _, rec := range recs {
			thing, ok := contract.ThingOf(rec.Class, rec.ID)
			if !ok || rec.Deleted || s.sharedNamed[class+"/"+thing] || (class == contract.ClassSettings && (s.sharedGeneric[thing] || retiredSettings[thing])) {
				continue
			}
			v, err := contract.DecodeValue(rec)
			if err != nil {
				continue
			}
			if things[thing] == nil {
				things[thing] = map[string][]byte{}
			}
			things[thing][v.K], _ = v.Bytes()
		}
		for thing, entries := range things {
			// The value of an object is no entry where the group holds entries inside it.
			inside := map[string]bool{}
			for k := range entries {
				for _, parent := range (objectCodec{}).parents(k) {
					inside[parent] = true
				}
			}
			for k, v := range entries {
				if !inside[k] {
					lines[class] = append(lines[class], thing+"\x00"+k+"\x00"+canonSum(v))
				}
			}
		}
	}
}

// returns reports whether t came back with its module and has to wait. Once it is what the
// records say, it is shared like every other thing. Called with sharedMu held, in each round.
func (s *ClusterState) returns(ctx context.Context, t sharedThing, synced bool) (waits bool) {
	stands, is := s.sharedReturning[t.key()]
	if !is {
		return false
	}
	if time.Since(s.sharedReturnFailed) < sharedSafety || !s.settleReturned(ctx, t, stands, synced) {
		return true
	}
	delete(s.sharedReturning, t.key())
	delete(s.sharedCaught, t.key())
	s.saveSharedNotes()
	s.stateGen.Add(1)
	return false
}

func (s *ClusterState) settleReturned(ctx context.Context, t sharedThing, stands string, synced bool) (done bool) {
	stale := s.node.Stale()
	if stale {
		if !synced {
			return false // this node dropped its records, and they come again
		}
		if s.node.TakesGroupState() {
			return true // syncThing takes the thing as the group holds it
		}
	}
	all, err := s.node.State(t.class)
	if err != nil {
		s.sharedDue.Store(true)
		return false
	}
	recs := t.recordsOf(all)
	if len(recs) == 0 && stands == thingUnknown {
		if stale && time.Since(s.returnedSince()) < returnedAloneWait {
			s.sharedDue.Store(true)
			return false
		}
		return synced // nobody in the group has it
	}
	blob, err := t.read(ctx)
	if err != nil {
		s.sharedDue.Store(true)
		return false
	}
	local, err := t.codec.split(blob)
	if err != nil {
		ratelog.Warn(s.core.Log, "cluster: a value of a module that came back is not read as entries, it is not shared", "thing", t.key(), "err", err)
		return false
	}
	var set, gone map[string][]byte
	var del []string
	if stands == thingLeft {
		set, del, gone = t.changesSince(recs, local, s.marksOf(t))
	} else {
		set, del, gone = t.groupChanges(local, t.groupEntries(recs))
	}
	return s.takeReturned(ctx, t, blob, local, set, del, gone)
}

// returnedSince is when this node came in step with things that wait.
func (s *ClusterState) returnedSince() time.Time {
	if s.sharedReturnedAt.IsZero() {
		s.sharedReturnedAt = time.Now()
	}
	return s.sharedReturnedAt
}

// takeReturned puts what the records say of a thing that came back into its value.
func (s *ClusterState) takeReturned(ctx context.Context, t sharedThing, blob []byte, local, set map[string][]byte, del []string, gone map[string][]byte) (done bool) {
	marks := s.marksOf(t)
	stored := local
	if len(set)+len(del) > 0 {
		var err error
		if stored, err = s.writeJoined(ctx, t, blob, set, del); err != nil {
			if errors.Is(err, store.ErrChanged) {
				s.sharedDue.Store(true)
			} else {
				s.sharedReturnFailed = time.Now()
				ratelog.Error(s.core.Log, "cluster: a module came back and the group's value was not applied; this node hands nothing of it over and tries again", "thing", t.key(), "err", err)
			}
			return false
		}
		for k, was := range gone {
			_ = s.node.Keep(t.key()+" "+k, was)
		}
		s.core.Log.Warn("cluster: a module came back and took the group's value; what this node held of it is kept in cluster.db (table replaced)", "thing", t.key(), "taken", len(set), "dropped", len(del))
	}
	for k := range set {
		if v, ok := stored[k]; ok {
			s.setMark(t, k, v)
		}
	}
	for _, k := range del {
		s.dropMark(t, k)
	}
	for k := range marks {
		if _, here := stored[k]; !here {
			if rec, err := s.entryRecord(t, k); err == nil && (rec == nil || rec.Deleted) {
				s.dropMark(t, k) // gone here and in the group
			}
		}
	}
	s.saveMarks(t)
	return true
}

// recordsOf are the records of t among those of its class.
func (t sharedThing) recordsOf(class []*contract.Record) []*contract.Record {
	return slices.DeleteFunc(slices.Clone(class), func(rec *contract.Record) bool {
		thing, ok := contract.ThingOf(rec.Class, rec.ID)
		return !ok || thing != t.id
	})
}

// changesSince is groupChanges for a thing whose marks are those of the time its module left.
// An entry that only this node changed or removed since its mark stays as it is, and so does
// one that never was in the group: both are handed over later. In everything else the group
// was later.
func (t sharedThing) changesSince(recs []*contract.Record, local map[string][]byte, marks map[string]string) (set map[string][]byte, del []string, gone map[string][]byte) {
	set, gone = map[string][]byte{}, map[string][]byte{}
	drop := func(k string) {
		if cur, here := local[k]; here {
			del = append(del, k)
			gone[k] = cur
		}
	}
	recorded := map[string]bool{}
	for _, rec := range recs {
		v, err := contract.DecodeValue(rec)
		if err != nil {
			continue
		}
		p, _ := entryValue(rec)
		recorded[v.K] = true
		mark, marked := marks[v.K]
		cur, here := local[v.K]
		switch {
		case p.v == nil:
			drop(v.K)
		case marked && t.marked(v.K, mark, p.v), here && t.same(v.K, cur, p.v):
		default:
			set[v.K] = p.v
			if here {
				gone[v.K] = cur
			}
		}
	}
	for k := range marks {
		if !recorded[k] && !tooLarge(k, local[k]) {
			drop(k)
		}
	}
	return set, del, gone
}

// tooLarge reports whether an entry is not shared because of its size: it holds on this node
// only, and has no record.
func tooLarge(k string, v []byte) bool {
	return len(k) > contract.MaxEntryKey || len(v) > contract.MaxData/4*3-2048
}

// genericNoted are the keys this node has shared so far as keys of the store.
func (s *ClusterState) genericNoted() []string {
	var ids []string
	_ = json.Unmarshal([]byte(s.node.Mark(markGenericThings)), &ids) // none when it is not read
	return ids
}

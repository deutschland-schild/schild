package internal

import (
	"encoding/json"
	"strings"

	contract "github.com/deutschland-schild/schild/contract/cluster"
)

// pendingEntry is an entry another node changed, waiting to be put into
// its value: v nil means it is gone.
type pendingEntry struct {
	v    []byte
	node string
}

// noteShared notes an entry another node published. It runs in the
// goroutine of the sync and only notes: the loop puts the entries of a
// thing into its value together, so ten changed rows are one write.
func (s *ClusterState) noteShared(rec *contract.Record) {
	v, err := contract.DecodeValue(rec)
	if err != nil {
		return
	}
	thing, ok := contract.ThingOf(rec.Class, rec.ID)
	if !ok {
		return
	}
	if rec.Class == contract.ClassSettings && retiredSettings[thing] {
		return // a thing of an older build: this one keeps the record and does nothing with it
	}
	p := pendingEntry{node: v.Node}
	if !rec.Deleted {
		val, _ := v.Bytes()
		if val == nil {
			val = []byte{}
		}
		p.v = val
	}
	s.sharedMu.Lock()
	defer s.sharedMu.Unlock()
	if !s.takesThing(rec.Class, thing, v.K) {
		return // of a module this build lacks: the record is kept, and nothing waits for it
	}
	if s.sharedPending[rec.Class+"/"+thing] == nil {
		s.sharedPending[rec.Class+"/"+thing] = map[string]pendingEntry{}
	}
	s.sharedPending[rec.Class+"/"+thing][v.K] = p
}

// marks returns what this node last brought in step with the group of a
// thing: entry key -> hash of its value. Called with sharedMu held.
//
// The hash is the one of the value in one JSON form (canonSum), not of its
// bytes, for every entry the gateway cuts out of JSON it owns
// (sharedThing.sum). A value is written in two forms: by the code that owns it, with
// the fields of an entry in the order of its Go type, and by the sync, which
// puts entries of other nodes in and writes the fields in the order of the
// alphabet. Compared by its bytes, every entry of a value read as changed
// after each such write, and the node published entries nobody had changed
// as its own, with a new clock. Such a record stood against what another
// node did with the entry at the same moment: a policy removed on one
// gateway came back when another gateway changed the policy of another
// website in the same second.
//
// A mark of this form starts with markForm. A mark without it is one of
// 0.1.0-alpha.15, which hashed the bytes of the entry (legacyMark), and
// migrateMarks rewrites it.
//
// The marks are stored in two places, so that a gateway set back to
// 0.1.0-alpha.15 finds marks it can read. That version reads the mark
// "entries:<thing>" and compares each mark with the hash of the bytes of the
// entry. Marks of the new form in that place read as "changed" on it for
// every entry: it took a record that repeated the last shared value as news,
// over a change made on the node that had not left yet. So that place keeps
// what 0.1.0-alpha.15 wrote there: per entry the hash of the bytes this node
// held when it brought the entry in step (sharedBase). The marks of the new
// form are stored next to it, under marksV2, each with the hash of the old
// place it was made with. A mark of the new form counts only while the old
// place still holds that hash. When the old place says something else, a
// gateway of the earlier version ran on this directory meanwhile and brought
// the entry in step anew: its mark is the later one, and it is read as a
// legacy mark, as after an upgrade.
func (s *ClusterState) marksOf(t sharedThing) map[string]string {
	if m, ok := s.sharedMarks[t.key()]; ok {
		return m
	}
	base := map[string]string{}
	if raw := s.node.Mark(marksV1 + t.key()); raw != "" {
		_ = json.Unmarshal([]byte(raw), &base)
	}
	v2 := map[string]markV2{}
	if raw := s.node.Mark(marksV2 + t.key()); raw != "" {
		_ = json.Unmarshal([]byte(raw), &v2)
	}
	m := make(map[string]string, len(base))
	for k, b := range base {
		if !legacyMark(b) {
			// Written by a build between the two releases, which put marks
			// of the new form into the old place. The hash of the bytes is
			// not known: the next round in step notes it.
			m[k] = b
			delete(base, k)
		} else if e, ok := v2[k]; ok && e.B == b && !legacyMark(e.M) {
			m[k] = e.M
		} else {
			m[k] = b
		}
	}
	s.sharedMarks[t.key()], s.sharedBase[t.key()] = m, base
	return m
}

// marksV1 is the place of the marks 0.1.0-alpha.15 reads and writes, marksV2
// the place of the marks of the new form. Both start with "entries:": a node
// that was away too long drops every mark that starts so (cluster.Node,
// forgetShared), in 0.1.0-alpha.15 too.
const (
	marksV1 = "entries:"
	marksV2 = "entries:v2:"
)

// markV2 is a mark of the new form as it is stored: the mark, and the hash
// of the bytes in the old place it belongs to.
type markV2 struct {
	M string `json:"m"`
	B string `json:"b"`
}

// setMark notes that this node brought entry k of t in step while it held v.
// Called with sharedMu held, after marksOf.
func (s *ClusterState) setMark(t sharedThing, k string, v []byte) {
	s.sharedMarks[t.key()][k] = t.mark(k, v)
	s.sharedBase[t.key()][k] = sum(v)
}

// dropMark forgets the mark of an entry that is gone.
func (s *ClusterState) dropMark(t sharedThing, k string) {
	delete(s.sharedMarks[t.key()], k)
	delete(s.sharedBase[t.key()], k)
}

// markForm starts a mark that says how it was made: the hash of the entry
// the way its thing compares values (sharedThing.sum).
const markForm = "2:"

// legacyMark reports whether a mark is one of 0.1.0-alpha.15: the hash of
// the bytes the gateway held of the entry then.
func legacyMark(m string) bool { return !strings.HasPrefix(m, markForm) }

// opaque reports whether an entry is a value the gateway does not read: a
// key, or a value of another owner in one piece. Such a value is the same
// only when its bytes are the same.
func (t sharedThing) opaque(k string) bool {
	o, ok := t.codec.(interface{ opaque(key string) bool })
	return ok && o.opaque(k)
}

// sum is the hash two values of an entry share when they are the same value.
// What the gateway cuts out of JSON it owns (a row, an item of a list, a
// field of an object) is the same when it says the same: the code that owns
// a value and the sync write the fields of an entry in different orders. An
// opaque entry is the same by its bytes.
func (t sharedThing) sum(k string, v []byte) string {
	if t.opaque(k) {
		return sum(v)
	}
	return canonSum(v)
}

func (t sharedThing) same(k string, v, w []byte) bool { return t.sum(k, v) == t.sum(k, w) }

// mark is the mark of an entry that holds v.
func (t sharedThing) mark(k string, v []byte) string { return markForm + t.sum(k, v) }

// marked reports whether mark m says v. A legacy mark was made of bytes
// this build cannot see any more, so it says v when it is the hash of the
// bytes of v or of v in one JSON form: a value the sync of the old build
// wrote is in that form already.
func (t sharedThing) marked(k, m string, v []byte) bool {
	if !legacyMark(m) {
		return m == t.mark(k, v)
	}
	return m != "" && (m == sum(v) || (!t.opaque(k) && m == canonSum(v)))
}

// entryRecord returns the record that is the state of an entry of a thing,
// nil when there is none.
func (s *ClusterState) entryRecord(t sharedThing, k string) (*contract.Record, error) {
	if s.sharedGet != nil {
		return s.sharedGet(t.key(), k)
	}
	return s.node.Get(t.class, contract.EntryID(t.id, k))
}

// entryValue returns what a record says of its entry: the value, nil for a
// removal. ok is false for a record that is not read.
func entryValue(rec *contract.Record) (p pendingEntry, ok bool) {
	v, err := contract.DecodeValue(rec)
	if err != nil {
		return p, false
	}
	p = pendingEntry{node: v.Node}
	if !rec.Deleted {
		val, _ := v.Bytes()
		if val == nil {
			val = []byte{}
		}
		p.v = val
	}
	return p, true
}

// migrateMarks rewrites the marks 0.1.0-alpha.15 left. A legacy mark is the
// hash of bytes, and a record that says the same in another order of fields
// does not match it: after an upgrade such a record read as news and took
// back a change made on this node that had not left yet. So each legacy
// mark is tied to a value this build can compare, while that value is still
// at hand: the entry as this node holds it, when nothing changed here, or
// else the record that is the state of the entry, which is the value this
// node last shared unless another node changed the entry since. It runs
// before the mesh starts (startSharedState), so no record of this run has
// replaced the last shared one, and again with every round until no legacy
// mark is left. A mark that fits neither stays as it is: the entry changed
// here and in the group, and syncThing keeps what this node held when the
// group's value replaces it. local is nil when the value was not read.
// Called with sharedMu held.
func (s *ClusterState) migrateMarks(t sharedThing, marks map[string]string, local map[string][]byte) {
	changed := false
	for k, m := range marks {
		if !legacyMark(m) {
			continue
		}
		if cur, here := local[k]; here && t.marked(k, m, cur) {
			marks[k] = t.mark(k, cur)
			changed = true
			continue
		}
		rec, err := s.entryRecord(t, k)
		if err != nil || rec == nil || rec.Deleted {
			continue
		}
		if p, ok := entryValue(rec); ok && t.marked(k, m, p.v) {
			marks[k] = t.mark(k, p.v)
			changed = true
		}
	}
	if changed {
		s.saveMarks(t)
	}
}

// saveMarks stores the marks of a thing in both places (marksOf). The old
// place first: a stop between the two writes leaves marks of the new form
// that do not fit the old place, and those are read as legacy marks, which
// say what this node holds.
func (s *ClusterState) saveMarks(t sharedThing) {
	marks, base := s.sharedMarks[t.key()], s.sharedBase[t.key()]
	v1, v2 := make(map[string]string, len(marks)), make(map[string]markV2, len(marks))
	for k, m := range marks {
		b, ok := base[k]
		switch {
		case legacyMark(m):
			v1[k] = m
		case ok:
			v1[k], v2[k] = b, markV2{M: m, B: b}
		default:
			// A mark of the new form without the hash of its bytes (marksOf)
			// stays where it was found until a round in step notes the hash.
			v1[k] = m
		}
	}
	raw, err := json.Marshal(v1)
	if err == nil {
		err = s.node.SetMark(marksV1+t.key(), string(raw))
	}
	if err == nil {
		if raw, err = json.Marshal(v2); err == nil {
			err = s.node.SetMark(marksV2+t.key(), string(raw))
		}
	}
	if err != nil {
		s.core.Log.Warn("cluster: marks not written", "thing", t.key(), "err", err)
	}
}

// deferEntry puts an entry of another node back among the notes, for the
// next round. A note that arrived meanwhile stands. Called with sharedMu
// held.
func (s *ClusterState) deferEntry(t sharedThing, k string, p pendingEntry) {
	if s.sharedPending[t.key()] == nil {
		s.sharedPending[t.key()] = map[string]pendingEntry{}
	}
	if _, newer := s.sharedPending[t.key()][k]; !newer {
		s.sharedPending[t.key()][k] = p
	}
	s.sharedDue.Store(true)
}

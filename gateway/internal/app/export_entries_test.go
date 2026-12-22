//go:build !release

package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync/atomic"
	"time"

	contract "github.com/deutschland-schild/schild/contract/cluster"
)

// NoteSharedEntry notes an entry of a key of the store as changed by another
// node, the way the handler of a record does, without a record: what a
// record leaves behind that lost against a later one before the loop of the
// shared things came to it.
func (s *ClusterState) NoteSharedEntry(key, entry string, v []byte) {
	t := s.genericThing(key)
	s.sharedMu.Lock()
	defer s.sharedMu.Unlock()
	if s.sharedPending[t.key()] == nil {
		s.sharedPending[t.key()] = map[string]pendingEntry{}
	}
	s.sharedPending[t.key()][entry] = pendingEntry{v: v, node: "web-x"}
}

// SharedEntryRecord returns the value and the origin of the record that is
// the state of an entry of a key of the store; "" when there is none.
func (s *ClusterState) SharedEntryRecord(key, entry string) (value, origin string) {
	rec, err := s.node.Get(contract.ClassSettings, contract.EntryID(key, entry))
	if err != nil || rec == nil || rec.Deleted {
		return "", ""
	}
	v, err := contract.DecodeValue(rec)
	if err != nil {
		return "", ""
	}
	b, _ := v.Bytes()
	return string(b), rec.Origin
}

// SetFirstKeysTimes shortens how long a node keeps the first keys of the
// browser check back, and returns how to undo it.
func SetFirstKeysTimes(settle, wait time.Duration) (undo func()) {
	a, b := firstKeysSettle, firstKeysWait
	firstKeysSettle, firstKeysWait = settle, wait
	return func() { firstKeysSettle, firstKeysWait = a, b }
}

// SharedEntryState says, for the message of a test that failed, what the
// loop of the shared things holds of an entry of a key of the store: the
// value the node last brought in step, whether a note of another node
// waits, how many rounds ran and when the last one started. It does not
// wait for a round that runs: a round that holds its lock for long is
// itself the finding.
func (s *ClusterState) SharedEntryState(key, entry string) string {
	t := s.genericThing(key)
	deadline := time.Now().Add(2 * time.Second)
	for !s.sharedMu.TryLock() {
		if time.Now().After(deadline) {
			return fmt.Sprintf("a round holds the lock for more than 2 s (rounds %d)", s.sharedRounds.Load())
		}
		time.Sleep(10 * time.Millisecond)
	}
	defer s.sharedMu.Unlock()
	mark := "none"
	if m, ok := s.sharedMarks[t.key()][entry]; ok {
		mark = "another value"
		for _, name := range []string{"web-1", "web-2"} {
			if t.marked(entry, m, []byte(`"`+name+`"`)) {
				mark = name
			}
		}
	}
	note := "none"
	if p, ok := s.sharedPending[t.key()][entry]; ok {
		note = fmt.Sprintf("%s from %s", p.v, p.node)
	}
	return fmt.Sprintf("mark %s, note %s, rounds %d, last round %s ago, work left %v",
		mark, note, s.sharedRounds.Load(), time.Since(s.sharedRan).Round(time.Millisecond), s.sharedDue.Load())
}

// SharedWork says how many entries of other gateways wait to be put into a
// thing ("class/id"), a running round included: the count is read between
// two rounds.
func (s *ClusterState) SharedWork(thing string) int {
	s.sharedMu.Lock()
	defer s.sharedMu.Unlock()
	return len(s.sharedPending[thing])
}

// FailEntryLookups makes the next n lookups of the record of one entry of a
// thing ("class/id") fail, and returns how many failed so far.
func (s *ClusterState) FailEntryLookups(thing, entry string, n int) (failed func() int) {
	var left, done atomic.Int64
	left.Store(int64(n))
	s.sharedMu.Lock()
	defer s.sharedMu.Unlock()
	s.sharedGet = func(th, k string) (*contract.Record, error) {
		if th == thing && k == entry && left.Add(-1) >= 0 {
			done.Add(1)
			return nil, errors.New("test: the record is not read")
		}
		class, id, _ := strings.Cut(th, "/")
		return s.node.Get(class, contract.EntryID(id, k))
	}
	return func() int { return int(done.Load()) }
}

// FailClassState makes the next n reads of the records of the group fail
// that a gateway makes for one thing ("class/id") at its first round in
// step, and returns how many failed so far. Set before the loops run
// (apptest.Options.BeforeLoops) it meets the first round.
func (s *ClusterState) FailClassState(thing string, n int) (failed func() int) {
	var left, done atomic.Int64
	left.Store(int64(n))
	s.sharedMu.Lock()
	defer s.sharedMu.Unlock()
	s.sharedState = func(th string) ([]*contract.Record, error) {
		if th == thing && left.Add(-1) >= 0 {
			done.Add(1)
			return nil, errors.New("test: the records are not read")
		}
		class, _, _ := strings.Cut(th, "/")
		return s.node.State(class)
	}
	return func() int { return int(done.Load()) }
}

// ShareObject shares a key of the store as an object that is cut into
// entries down to depth, as the website policies are at depth 2, without a
// check of what the value says. Call it on every gateway of the group
// before the key is stored.
func (s *ClusterState) ShareObject(key string, depth int) {
	s.sharedMu.Lock()
	defer s.sharedMu.Unlock()
	t := s.kvThing(key, objectCodec{depth: depth}, nil)
	s.genericThings(context.Background(), false) // the names are listed
	s.shared = append(s.shared, t)
	s.sharedNamed[t.key()] = true
	delete(s.sharedGeneric, key)
}

// MarksForEarlierRelease returns the marks of a key of the store as
// 0.1.0-alpha.15 reads them: entry -> mark.
func (s *ClusterState) MarksForEarlierRelease(key string) map[string]string {
	m := map[string]string{}
	_ = json.Unmarshal([]byte(s.node.Mark(marksV1+contract.ClassSettings+"/"+key)), &m)
	return m
}

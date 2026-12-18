package cluster

import (
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	contract "github.com/deutschland-schild/schild/contract/cluster"
)

// A node moves to another group when the secret of its configuration names
// another group than the one its directory holds: the group secret became
// known and was replaced, and the same new file was deployed to every node.
// Nobody wipes a directory by hand for that. The node keeps its key (so its
// id, and with it the names of its events and the cursors of the other
// nodes, stay), sets itself up in the new group and carries over what it
// held of the old one: every live record of every class but members,
// tombstones too. The old directory is kept aside.
//
// A carried record is signed by this node for the new group and keeps the
// clock of the record it comes from. So it is exactly as old in the new
// group as it was in the old one: a change another node made in the new
// group meanwhile is later and wins, and a lift or an erasure a node carries
// in later still beats the block or the value an earlier node carried.

const (
	// asideMark names a directory of a group this node left:
	// <dir>.replaced-<UTC time>.
	asideMark = ".replaced-"
	// asideKeep is how many of them stay; older ones are removed.
	asideKeep = 2
	// carryBatch bounds one transaction of the carry-over.
	carryBatch = 2000
	// stageMark names the directory a move builds before it takes the place
	// of the one the node is in: <dir>.moving-<UTC time>.
	stageMark = ".moving-"
)

// Moved is what a move to another group did.
type Moved struct {
	From, To string
	// Carried counts the records taken along, Skipped those that were not:
	// their time was over, or this version cannot read them.
	Carried, Skipped int
	// Aside is where the directory of the group before is kept.
	Aside string
}

// move replaces the directory of a node that belongs to another group than
// gk's. The new directory is built next to the old one and takes its place
// only when it is complete: a failure on the way leaves the node in the
// group it was in.
func move(dir, name, address string, secret []byte, now func() time.Time) (*Moved, error) {
	if now == nil {
		now = time.Now
	}
	gk, err := contract.GroupKey(secret)
	if err != nil {
		return nil, err
	}
	old, err := openState(dir, false, now)
	if err != nil {
		return nil, err
	}
	defer old.close()
	stamp := now().UTC().Format("20060102T150405Z")
	st, err := newMoveStage(dir, stamp, now)
	if err != nil {
		return nil, err
	}
	defer st.cleanup()
	m, err := memberOf(name, address, st.state.pub, st.state.now())
	if err != nil {
		return nil, err
	}
	out := &Moved{From: old.group, To: m.AdmitWith(gk, st.state.pub)}
	if err := st.state.enter(out.To, secret); err != nil {
		return nil, err
	}
	carry, err := entryCarry(old)
	if err != nil {
		return nil, err
	}
	if _, err := st.state.publish(contract.ClassMembers, st.state.id, m, false, time.Time{}); err != nil {
		return nil, err
	}
	if carry {
		if out.Carried, out.Skipped, err = st.state.carryFrom(old); err != nil {
			return nil, err
		}
	}
	st.state.close()
	st.closed = true
	old.close()

	out.Aside = dir + asideMark + stamp
	if err := swapDir(dir, st.dir, out.Aside); err != nil {
		return nil, err
	}
	st.done = true
	pruneAside(dir)
	return out, nil
}

// moveStage is the directory a move builds next to the one the node is in,
// its state, and the marks that say whether it is closed and whether it took
// the place of the old one: until it did, a failure on the way leaves
// nothing behind and the node in the group it was in.
type moveStage struct {
	dir    string
	state  *state
	closed bool
	done   bool
}

// newMoveStage builds the empty directory of a move next to dir and opens
// its state with the key the node keeps. A failure removes the directory
// again.
func newMoveStage(dir, stamp string, now func() time.Time) (*moveStage, error) {
	st := &moveStage{dir: dir + stageMark + stamp}
	if err := os.RemoveAll(st.dir); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(st.dir, 0o700); err != nil {
		return nil, err
	}
	key, err := os.ReadFile(filepath.Join(dir, keyFile))
	if err != nil {
		_ = os.RemoveAll(st.dir)
		return nil, err
	}
	if err := os.WriteFile(filepath.Join(st.dir, keyFile), key, 0o600); err != nil {
		_ = os.RemoveAll(st.dir)
		return nil, err
	}
	s, err := openState(st.dir, false, now)
	if err != nil {
		_ = os.RemoveAll(st.dir)
		return nil, err
	}
	st.state = s
	return st, nil
}

// cleanup closes the state of a move the move left open, and removes the
// directory of a move that did not take the place of the old one.
func (st *moveStage) cleanup() {
	if !st.closed {
		st.state.close()
	}
	if !st.done {
		_ = os.RemoveAll(st.dir)
	}
}

// swapDir puts the directory of the move in the place of dir and keeps the
// one the node was in aside. A rename that fails puts the old directory
// back: nothing of it was touched.
func swapDir(dir, fresh, aside string) error {
	if err := os.RemoveAll(aside); err != nil {
		return err
	}
	if err := os.Rename(dir, aside); err != nil {
		return err
	}
	if err := os.Rename(fresh, dir); err != nil {
		// Back to the group before: nothing of it was touched.
		if back := os.Rename(aside, dir); back != nil {
			return fmt.Errorf("cluster: the new directory could not take its place (%w) and the old one is at %s", err, aside)
		}
		return err
	}
	return nil
}

// enter makes an empty state a node of group, with the hash key the secret
// gives every node of it.
func (s *state) enter(group string, secret []byte) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := setMeta(tx, "group", []byte(group)); err != nil {
		return err
	}
	hk := sha256.Sum256(append([]byte("schild-group-hash-key:"), secret...))
	if err := setMeta(tx, metaHashKey, hk[:16]); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	s.group = group
	return nil
}

// pruneAside removes the directories of groups left before, but the newest
// asideKeep. Their names sort by time.
func pruneAside(dir string) {
	parent, base := filepath.Dir(dir), filepath.Base(dir)
	entries, err := os.ReadDir(parent)
	if err != nil {
		return
	}
	var aside []string
	for _, e := range entries {
		if e.IsDir() && strings.HasPrefix(e.Name(), base+asideMark) {
			aside = append(aside, e.Name())
		}
	}
	sort.Strings(aside)
	for i := 0; i < len(aside)-asideKeep; i++ {
		_ = os.RemoveAll(filepath.Join(parent, aside[i]))
	}
}

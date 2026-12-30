package mesh

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand/v2"
	"testing"
	"time"

	contract "github.com/deutschland-schild/schild/contract/cluster"
)

// rowNode is a gateway that writes one account. Nothing runs: the test says who hands what to
// whom, and when.
type rowNode struct {
	*Node
	t *testing.T
	// earlier is a gateway of an earlier release: the later clock wins, and nothing else counts.
	earlier bool
	// skew is how far its clock is off.
	skew time.Duration
}

const rowKey = `["admin"]`

var rowID = contract.EntryID("users", rowKey)

// rowNodes are gateways that know each other. clock is the right time.
func rowNodes(t *testing.T, clock *time.Time, skews ...time.Duration) []*rowNode {
	t.Helper()
	var nodes []*rowNode
	for i, skew := range skews {
		dir, name := t.TempDir()+"/cluster", fmt.Sprintf("web-%d", i+1)
		if _, _, err := Configure(dir, name, fmt.Sprintf("10.0.0.%d:8790", i+1), testSecret, nil); err != nil {
			t.Fatal(err)
		}
		n, err := Open(Options{Dir: dir, Log: quiet(), Now: func() time.Time { return clock.Add(skew) }})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { n.Close() })
		nodes = append(nodes, &rowNode{Node: n, t: t, skew: skew})
	}
	for _, from := range nodes {
		for _, to := range nodes {
			from.give(to)
		}
	}
	return nodes
}

// give hands to what it lacks, as the answer of a sync call does. It reports whether to has
// another record of the account after it.
func (from *rowNode) give(to *rowNode) bool {
	from.t.Helper()
	if from == to {
		return false
	}
	mine, err := from.vector()
	if err != nil {
		from.t.Fatal(err)
	}
	theirs, _ := to.vector()
	recs, covered, _, err := from.afterOf(context.Background(), mine, theirs, 1000)
	if err != nil {
		from.t.Fatal(err)
	}
	before := to.row()
	if !to.earlier {
		if _, err := to.take(recs, covered); err != nil {
			from.t.Fatal(err)
		}
	} else if tx, err := to.db.Begin(); err != nil {
		from.t.Fatal(err)
	} else {
		for _, raw := range recs {
			var rec contract.Record
			if json.Unmarshal(raw, &rec) != nil || rec.Seq <= theirs[rec.Origin] {
				continue
			}
			if _, err := put(tx, &rec, raw); err != nil {
				from.t.Fatal(err)
			}
		}
		for origin, seq := range covered {
			if err := raiseVector(tx, origin, seq); err != nil {
				from.t.Fatal(err)
			}
		}
		if err := tx.Commit(); err != nil {
			from.t.Fatal(err)
		}
	}
	after := to.row()
	return after != nil && (before == nil || before.Sig != after.Sig)
}

func (n *rowNode) row() *contract.Record {
	n.t.Helper()
	rec, err := n.Get(contract.ClassLogins, rowID)
	if err != nil {
		n.t.Fatal(err)
	}
	return rec
}

func (n *rowNode) write(created int64, hash string) error {
	row := fmt.Sprintf(`["admin",%q,"admin",%d]`, hash, created)
	_, err := n.Publish(contract.ClassLogins, rowID, contract.NewValue(rowKey, []byte(row), "web"), false, time.Time{})
	return err
}

func (n *rowNode) remove() {
	n.t.Helper()
	removed := n.now()
	if life, ok := contract.Generation(n.row()); ok && life > removed.UnixMilli() {
		removed = time.UnixMilli(life)
	}
	if _, err := n.Publish(contract.ClassLogins, rowID, contract.Value{K: rowKey, Node: "web"}, true, contract.RemovalExpires(removed)); err != nil {
		n.t.Fatal(err)
	}
}

func generationOf(t *testing.T, rec *contract.Record) int64 {
	t.Helper()
	life, ok := contract.Generation(rec)
	if !ok {
		t.Fatalf("a record without a time: %+v", rec)
	}
	return life
}

// settle hands everything around until nothing changes.
func settle(t *testing.T, nodes []*rowNode) {
	t.Helper()
	for round := 0; ; round++ {
		if round > 20 {
			t.Fatal("the gateways do not come to rest")
		}
		changed := false
		for _, from := range nodes {
			for _, to := range nodes {
				changed = from.give(to) || changed
			}
		}
		if !changed {
			break
		}
	}
	for _, n := range nodes[1:] {
		if n.row().Sig != nodes[0].row().Sig {
			t.Fatalf("%s and %s hold different records", n.Name(), nodes[0].Name())
		}
	}
}

// A is cut off from B: the account is deleted on A, and changed later on B.
func TestADeletedAccountStaysDeleted(t *testing.T) {
	for name, order := range map[string][][2]int{
		"the change arrives first":              {{1, 0}, {0, 1}},
		"the deletion arrives first":            {{0, 1}, {1, 0}},
		"over a third that learns the deletion": {{0, 2}, {1, 2}, {2, 0}, {2, 1}},
		"over a third that learns the change":   {{1, 2}, {0, 2}, {2, 1}, {2, 0}},
	} {
		t.Run(name, func(t *testing.T) {
			clock := time.Now().Add(time.Minute)
			nodes := rowNodes(t, &clock, 0, 0, 0)
			a, b := nodes[0], nodes[1]
			if err := a.write(clock.UnixMilli(), "first"); err != nil {
				t.Fatal(err)
			}
			settle(t, nodes)
			clock = clock.Add(10 * time.Minute)
			a.remove()
			expires := a.row().Expires
			clock = clock.Add(5 * time.Minute)
			if err := b.write(generationOf(t, b.row()), "second"); err != nil {
				t.Fatal(err)
			}
			for _, o := range order {
				nodes[o[0]].give(nodes[o[1]])
			}
			settle(t, nodes)
			if rec := a.row(); !rec.Deleted || rec.Expires != expires {
				t.Fatalf("the account is back, or the time of its removal moved: %+v", rec)
			}
			// Created again it is a new account, and a change of the old one does not count.
			clock = clock.Add(time.Minute)
			if err := b.write(clock.UnixMilli(), "third"); err != nil {
				t.Fatal(err)
			}
			settle(t, nodes)
			if a.row().Deleted {
				t.Fatal("an account created after the removal is gone")
			}
			if err := a.write(clock.Add(-30*time.Minute).UnixMilli(), "old"); !errors.Is(err, ErrOutlived) {
				t.Fatalf("a change of the old account: %v, want ErrOutlived", err)
			}
		})
	}
}

// Whatever happens on whichever gateway and in whatever order the records arrive, all hold the
// same in the end: the last life of the account, or its removal. With gateways of an earlier
// release in the group they still hold the same and come to rest.
func TestEveryOrderEndsTheSame(t *testing.T) {
	for seed := range uint64(150) {
		for _, earlier := range []int{0, 1, 2} {
			random := rand.New(rand.NewPCG(seed, uint64(earlier)))
			clock := time.Now().Add(time.Minute)
			nodes := rowNodes(t, &clock, 0, 20*time.Second, -20*time.Second, 5*time.Second)
			for i := range earlier {
				nodes[i].earlier = true
			}
			var last int64
			note := func(n *rowNode) { last = max(last, generationOf(t, n.row())) }
			for range 30 {
				clock = clock.Add(time.Duration(random.IntN(40_000)) * time.Millisecond)
				n := nodes[random.IntN(len(nodes))]
				switch rec := n.row(); {
				case random.IntN(3) > 0:
					n.give(nodes[random.IntN(len(nodes))])
				case rec == nil || rec.Deleted:
					created := n.now().UnixMilli()
					if rec != nil && created <= generationOf(t, rec) {
						created = generationOf(t, rec) + 1 // settleLives
					}
					if err := n.write(created, "created"); err != nil {
						t.Fatal(err)
					}
					note(n)
				case random.IntN(2) == 0:
					n.remove()
					note(n)
				default:
					if err := n.write(generationOf(t, rec), fmt.Sprint(clock.UnixMilli())); err != nil {
						t.Fatal(err)
					}
				}
			}
			settle(t, nodes)
			if rec := nodes[0].row(); rec != nil && earlier == 0 && generationOf(t, rec) != last {
				t.Fatalf("seed %d: the state is of %d, the last life is of %d", seed, generationOf(t, rec), last)
			}
		}
	}
}

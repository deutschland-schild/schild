//go:build !release

package test

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	contract "github.com/deutschland-schild/schild/contract/cluster"
	clusterimpl "github.com/deutschland-schild/schild/gateway/feature/cluster/internal"
	"github.com/deutschland-schild/schild/gateway/feature/cluster/internal/mesh"
	"github.com/deutschland-schild/schild/gateway/feature/humancheck/humanchecktest"
	"github.com/deutschland-schild/schild/gateway/internal/apptest"
	"github.com/deutschland-schild/schild/gateway/internal/apptest/group_of_gateways"
)

// A note of a change that is not the state of its entry any more is not
// applied: the record that won decides. (Third lab measurement, S2: a node
// noted the record of another node, published its own a moment later, which
// won, and then put the noted value in. It ran with a value no record held,
// its marks said "in step", and only the repair half a minute later ended
// it.)
func TestNoteOfARecordThatLostIsNotApplied(t *testing.T) {
	apptest.Parallel(t)
	a, b := group_of_gateways.Pair(t)
	ctx := context.Background()
	const key = "future_winner_v1"
	if err := apptest.DatabaseOf(b.H.Gateway).Put(ctx, key, []byte(`{"mode":"won"}`)); err != nil {
		t.Fatal(err)
	}
	a.H.WaitFor("web-1 holds the value web-2 set", func() bool { return apptest.SameJSON(kvOf(a, key), `{"mode":"won"}`) })
	b.H.WaitFor("the record of web-2 is the state", func() bool {
		v, origin := group_of_gateways.StateOf(b.H).SharedEntryRecord(key, `o["mode"]`)
		return v == `"won"` && origin == group_of_gateways.NodeOf(b.H).ID()
	})
	// The note of a record that lost against it, as the handler left it.
	rounds := group_of_gateways.StateOf(b.H).SharedRounds()
	group_of_gateways.StateOf(b.H).NoteSharedEntry(key, `o["mode"]`, []byte(`"lost"`))
	b.H.WaitFor("web-2 looked at the note", func() bool { return group_of_gateways.StateOf(b.H).SharedRounds() > rounds })
	if got := kvOf(b, key); !apptest.SameJSON(got, `{"mode":"won"}`) {
		t.Fatalf("web-2 applied the value of a record that lost: %s", got)
	}
	time.Sleep(time.Second)
	if got := kvOf(a, key); !apptest.SameJSON(got, `{"mode":"won"}`) {
		t.Fatalf("web-1 holds %s", got)
	}
}

// Two nodes that write the same entries at the same moment end with the
// same values, those of the records that won, without a repair. Each value
// has many fields, so a node is still handing its fields over one by one
// when the fields of the other arrive: that is the moment of the fault
// above (a field of the other node is noted, the node's own record of it
// follows and wins, and the note used to be applied all the same).
func TestTwoNodesWritingOneEntryAtOnceEndWithTheWinner(t *testing.T) {
	// Not parallel, so that the repair can be put off for this test alone:
	// the nodes hand over 720 records one by one, which took longer than
	// the 30 s to the repair under the race detector next to other groups.
	// With the repair two minutes away the wait below can be long, and the
	// test still says that no repair ran.
	t.Cleanup(clusterimpl.SetStateDiffTimes(10*time.Second, 2*time.Minute, 2*time.Minute))
	a, b := group_of_gateways.Pair(t)
	ctx := context.Background()
	for _, g := range []*group_of_gateways.GroupNode{a, b} {
		g := g
		g.H.WaitFor(g.Name+" is in step", func() bool { return group_of_gateways.ClusterOf(g.H.Gateway).InService() })
	}
	const keys, fields = 6, 60
	value := func(name string) []byte {
		m := map[string]string{}
		for f := 0; f < fields; f++ {
			m[fmt.Sprintf("f%02d", f)] = name
		}
		v, _ := json.Marshal(m)
		return v
	}
	for i := 0; i < keys; i++ {
		key := fmt.Sprintf("future_race_%d_v1", i)
		var wg sync.WaitGroup
		for _, g := range []*group_of_gateways.GroupNode{a, b} {
			g := g
			wg.Add(1)
			go func() {
				defer wg.Done()
				if err := apptest.DatabaseOf(g.H.Gateway).Put(ctx, key, value(g.Name)); err != nil {
					t.Error(err)
				}
			}()
		}
		wg.Wait()
		time.Sleep(300 * time.Millisecond)
	}
	// Both hold, for every field, the value of its record, soon and by
	// themselves.
	agree := func() string {
		for i := 0; i < keys; i++ {
			key := fmt.Sprintf("future_race_%d_v1", i)
			var va, vb map[string]string
			if json.Unmarshal([]byte(kvOf(a, key)), &va) != nil || json.Unmarshal([]byte(kvOf(b, key)), &vb) != nil || len(va) != fields {
				return key + ": not there yet"
			}
			for f := 0; f < fields; f++ {
				name := fmt.Sprintf("f%02d", f)
				ra, _ := group_of_gateways.StateOf(a.H).SharedEntryRecord(key, `o["`+name+`"]`)
				rb, _ := group_of_gateways.StateOf(b.H).SharedEntryRecord(key, `o["`+name+`"]`)
				if ra == "" || ra != rb {
					return fmt.Sprintf("%s.%s: records %q and %q", key, name, ra, rb)
				}
				if want := strings.Trim(ra, `"`); va[name] != want || vb[name] != want {
					entry := `o["` + name + `"]`
					return fmt.Sprintf("%s.%s: the record says %s, web-1 holds %s, web-2 holds %s\nweb-1: %s\nweb-2: %s", key, name, want, va[name], vb[name],
						group_of_gateways.StateOf(a.H).SharedEntryState(key, entry), group_of_gateways.StateOf(b.H).SharedEntryState(key, entry))
				}
			}
		}
		return ""
	}
	// The wait is long for the race detector on a busy CI machine, and
	// shorter than the repair, which must not have run.
	deadline := time.Now().Add(90 * time.Second)
	for agree() != "" && time.Now().Before(deadline) {
		time.Sleep(100 * time.Millisecond)
	}
	if d := agree(); d != "" {
		t.Fatalf("after two nodes wrote the same entries at once: %s", d)
	}
	if n := group_of_gateways.StateOf(a.H).StateRepairs() + group_of_gateways.StateOf(b.H).StateRepairs(); n != 0 {
		t.Fatalf("%d repairs ran", n)
	}
}

// A change made on this node while a value of another node is written is a
// change of its own: it goes to the group. The round used to read the value
// back after it wrote it and to note what it read as in step, so a change
// that landed between the two stayed on this node only, and the repair put
// the value of the group back over it.
func TestChangeWhileAValueOfTheGroupIsWrittenLeaves(t *testing.T) {
	apptest.Parallel(t)
	a, b := group_of_gateways.Pair(t)
	ctx := context.Background()
	for _, g := range []*group_of_gateways.GroupNode{a, b} {
		g := g
		g.H.WaitFor(g.Name+" is in step", func() bool { return group_of_gateways.ClusterOf(g.H.Gateway).InService() })
	}
	const key = "future_meanwhile_v1"
	var once sync.Once
	// The reload runs after web-1 stored the value of web-2 and before it
	// reads the value back.
	group_of_gateways.StateOf(a.H).OnSharedKey(key, func(ctx context.Context, v []byte) {
		once.Do(func() {
			if err := apptest.DatabaseOf(a.H.Gateway).Put(ctx, key, []byte(`{"mode":"meanwhile"}`)); err != nil {
				t.Error(err)
			}
		})
	})
	if err := apptest.DatabaseOf(b.H.Gateway).Put(ctx, key, []byte(`{"mode":"group"}`)); err != nil {
		t.Fatal(err)
	}
	for _, g := range []*group_of_gateways.GroupNode{b, a} {
		g := g
		g.H.WaitFor(g.Name+" holds the change web-1 made meanwhile", func() bool { return apptest.SameJSON(kvOf(g, key), `{"mode":"meanwhile"}`) })
	}
	if n := group_of_gateways.StateOf(a.H).StateRepairs() + group_of_gateways.StateOf(b.H).StateRepairs(); n != 0 {
		t.Fatalf("%d repairs ran", n)
	}
}

// The first keys of the browser check leave the node that writes them entry
// by entry. A node that holds only some of them so far still waits for the
// rest and does not add its own: one node writes the first keys, and the
// empty map of the policies that every new node holds next to them.
func TestFirstKeysThatArriveInPartsAreNotMixed(t *testing.T) {
	// Nobody hands its own over for the length of this test.
	// Undone after the nodes stopped: cleanups run after a defer, and a
	// node that still runs reads the times.
	t.Cleanup(clusterimpl.SetFirstKeysTimes(time.Minute, time.Minute))
	a, b := group_of_gateways.Pair(t)
	for _, g := range []*group_of_gateways.GroupNode{a, b} {
		g := g
		g.H.WaitFor(g.Name+" is in step", func() bool { return group_of_gateways.ClusterOf(g.H.Gateway).InService() })
	}
	hand := func(entry, value string) {
		t.Helper()
		if _, err := group_of_gateways.NodeOf(a.H).Publish(contract.ClassSettings, contract.EntryID(humanchecktest.HumanCheckStoreKey, entry),
			contract.NewValue(entry, []byte(value), a.Name), false, time.Time{}); err != nil {
			t.Fatal(err)
		}
	}
	st := *apptest.HumanCheckOf(t, a.H.Gateway).Current()
	js := func(v any) string {
		raw, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}
	hand(`["prefix"]`, js(st.Prefix))
	b.H.WaitFor("web-2 took the first of the keys", func() bool { return apptest.HumanCheckOf(t, b.H.Gateway).Current().Prefix == st.Prefix })
	// Several looks of the loop later the rest of web-2 is still its own.
	time.Sleep(1500 * time.Millisecond)
	for _, entry := range []string{`["challenge_key"]`, `["clearance_key"]`, `["keys_rotated_at"]`} {
		if _, origin := group_of_gateways.StateOf(b.H).SharedEntryRecord(humanchecktest.HumanCheckStoreKey, entry); origin != "" {
			t.Errorf("web-2 handed over %s of its own keys", entry)
		}
	}
	hand(`["challenge_key"]`, js(st.ChallengeKey))
	hand(`["clearance_key"]`, js(st.ClearanceKey))
	hand(`["keys_rotated_at"]`, js(st.KeysRotatedAt))
	b.H.WaitFor("web-2 runs the keys of web-1", func() bool {
		x := apptest.HumanCheckOf(t, b.H.Gateway).Current()
		return string(x.ChallengeKey) == string(st.ChallengeKey) && string(x.ClearanceKey) == string(st.ClearanceKey)
	})
	// The map of the policies is empty on a new node and an entry of its
	// own, made at the first start like the keys. It leaves web-1 with them
	// and may arrive after the last key: web-2 waits for it as well. It
	// used to hand over its own here, the one record of a second writer.
	const policies = `["entries"]`
	time.Sleep(1500 * time.Millisecond)
	if _, origin := group_of_gateways.StateOf(b.H).SharedEntryRecord(humanchecktest.HumanCheckStoreKey, policies); origin != "" {
		t.Errorf("web-2 handed over its own empty map of the policies (the record is of %s)", origin)
	}
	hand(policies, `{}`)
	b.H.WaitFor("web-2 holds the map of the policies of web-1", func() bool {
		_, origin := group_of_gateways.StateOf(b.H).SharedEntryRecord(humanchecktest.HumanCheckStoreKey, policies)
		return origin == group_of_gateways.NodeOf(a.H).ID()
	})
}

// The first keys of the browser check are made once for a new cluster:
// three nodes set up by the same files and started one after the other
// come in step at about the same moment, each with keys of its own. One of
// them, the node that keeps the cluster's tasks, hands its keys over; the
// others take them and publish none. (Third lab measurement, S2: two nodes
// wrote them in the first second.)
func TestFirstKeysOfTheBrowserCheckAreWrittenByOneNode(t *testing.T) {
	// The wait is long here: under the race detector in CI a whole package
	// runs for minutes, and a keeper that comes in step after another node's
	// wait ended makes that node hand its own keys on as well (two writers).
	// A node counts itself as the keeper until it knows a member with a
	// lower id, so the first node leads while the others start. With 4 s
	// that happened in CI: the three starts took longer, and the first node
	// and the keeper both handed keys on. 15 s is the time the test now
	// takes at least.
	// Undone after the nodes stopped: cleanups run after a defer, and a
	// node that still runs reads the times.
	t.Cleanup(clusterimpl.SetFirstKeysTimes(15*time.Second, 60*time.Second))
	secretFile := filepath.Join(t.TempDir(), "cluster.secret")
	secret, err := mesh.NewSecret()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(secretFile, []byte(secret+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var nodes []*group_of_gateways.GroupNode
	for i := 1; i <= 3; i++ {
		nodes = append(nodes, &group_of_gateways.GroupNode{Dir: t.TempDir(), Addr: apptest.FreeAddr(t), Name: fmt.Sprintf("web-%d", i)})
	}
	var wg sync.WaitGroup
	for _, g := range nodes {
		wg.Add(1)
		go func(g *group_of_gateways.GroupNode) {
			defer wg.Done()
			g.H = apptest.New(t, apptest.Options{Dir: g.Dir, ModuleSettings: group_of_gateways.InGroup(fmt.Sprintf(`{"enabled": true, "name": %q, "listen": %q, "secret_file": %q, "peers": [%q, %q, %q]}`,
				g.Name, g.Addr, secretFile, nodes[0].Addr, nodes[1].Addr, nodes[2].Addr))})
		}(g)
	}
	wg.Wait()
	for _, g := range nodes {
		if group_of_gateways.NodeOf(g.H) == nil {
			t.Fatalf("%s: no cluster node", g.Name)
		}
	}
	for _, g := range nodes {
		g := g
		g.H.WaitFor(g.Name+" is in service", func() bool { return group_of_gateways.ClusterOf(g.H.Gateway).InService() })
	}
	// Every node ends with the same keys.
	nodes[0].H.WaitFor("the three nodes run the same keys", func() bool {
		x := apptest.HumanCheckOf(t, nodes[0].H.Gateway).Current()
		for _, g := range nodes[1:] {
			y := apptest.HumanCheckOf(t, g.H.Gateway).Current()
			if x == nil || y == nil || string(x.ClearanceKey) != string(y.ClearanceKey) || string(x.ChallengeKey) != string(y.ChallengeKey) || x.Prefix != y.Prefix {
				return false
			}
		}
		return true
	})
	// And one node wrote every entry of them. Usually the keeper, the node
	// with the lowest id; on a slow machine (the race detector in CI) the
	// keeper may come in step after another node's wait ended and that node
	// handed on its own keys: either way it is one writer, never a mix.
	writer := ""
	for _, g := range nodes {
		recs, err := group_of_gateways.NodeOf(g.H).State(contract.ClassSettings)
		if err != nil {
			t.Fatal(err)
		}
		n := 0
		for _, r := range recs {
			if thing, ok := contract.ThingOf(r.Class, r.ID); !ok || thing != humanchecktest.HumanCheckStoreKey {
				continue
			}
			n++
			if writer == "" {
				writer = r.Origin
			}
			if r.Origin != writer {
				t.Errorf("%s holds entries of the browser check from two writers (%s and %s)", g.Name, writer, r.Origin)
			}
		}
		if n == 0 {
			t.Errorf("%s holds no record of the browser check", g.Name)
		}
	}
	for _, g := range nodes {
		if n := group_of_gateways.StateOf(g.H).StateRepairs(); n != 0 {
			t.Errorf("%s repaired %d times", g.Name, n)
		}
	}
}

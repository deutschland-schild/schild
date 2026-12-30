//go:build !release

package test

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"path/filepath"
	"testing"
	"time"

	contract "github.com/deutschland-schild/schild/contract/cluster"
	"github.com/deutschland-schild/schild/gateway/internal/apptest"
	"github.com/deutschland-schild/schild/gateway/internal/apptest/group_of_gateways"
	"github.com/deutschland-schild/schild/gateway/internal/core"
)

// A gateway of 0.1.0-alpha.15 noted what it brought in step with the group
// as the hash of the bytes of an entry. A later build compares what an entry
// says. The tests below start a gateway on notes of the old form, as an
// upgrade does, and look at what it does with a change the group has not
// seen yet (contracts/cluster.md section 5: a record that tells a node the
// value it already brought in step never takes back a change of that node
// that has not left yet).

const (
	upgradeKey    = "upgrade_v1"
	upgradeEntry  = `o["a"]`
	upgradeOther  = `o["c"]`
	upgradeShared = `{"z":1,"b":2}` // fields not in the order of the alphabet
	upgradeStart  = `{"a":` + upgradeShared + `,"c":{"y":1,"x":2}}`
)

func byteSum(v string) string {
	h := sha256.Sum256([]byte(v))
	return hex.EncodeToString(h[:])
}

// upgradeScene is a pair that shares upgradeStart, with web-1 stopped.
func upgradeScene(t *testing.T) (a, b *group_of_gateways.GroupNode) {
	t.Helper()
	a, b = group_of_gateways.Pair(t)
	group_of_gateways.InService(t, a, b)
	if err := apptest.DatabaseOf(a.H.Gateway).Put(context.Background(), upgradeKey, []byte(upgradeStart)); err != nil {
		t.Fatal(err)
	}
	b.H.WaitFor("web-2 holds the value", func() bool { return kvOf(b, upgradeKey) != "" })
	a.H.WaitFor("web-1 noted the value as in step", func() bool {
		var m map[string]string
		_ = json.Unmarshal([]byte(group_of_gateways.NodeOf(a.H).Mark("entries:settings/"+upgradeKey)), &m)
		return len(m) == 2
	})
	if err := a.H.Stop(); err != nil {
		t.Fatal(err)
	}
	return a, b
}

// oldMarks writes the notes of a stopped gateway the way 0.1.0-alpha.15
// wrote them: per entry the hash of the bytes it held.
func oldMarks(t *testing.T, g *group_of_gateways.GroupNode, entries map[string]string) {
	t.Helper()
	m := map[string]string{}
	for k, v := range entries {
		m[k] = byteSum(v)
	}
	raw, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	group_of_gateways.ExecCluster(t, g.ClusterDir(), `UPDATE meta SET v = ? WHERE k = ?`, string(raw), "mark:entries:settings/"+upgradeKey)
	// That release knew no other place of marks.
	group_of_gateways.ExecCluster(t, g.ClusterDir(), `DELETE FROM meta WHERE k = ?`, "mark:entries:v2:settings/"+upgradeKey)
}

// earlierReleaseRan writes the notes of a stopped gateway the way a gateway
// of 0.1.0-alpha.15 leaves them that ran on the directory of a later build:
// it wrote its own notes and did not touch the notes of the later build.
func earlierReleaseRan(t *testing.T, g *group_of_gateways.GroupNode, entries map[string]string) {
	t.Helper()
	m := map[string]string{}
	for k, v := range entries {
		m[k] = byteSum(v)
	}
	raw, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	group_of_gateways.ExecCluster(t, g.ClusterDir(), `UPDATE meta SET v = ? WHERE k = ?`, string(raw), "mark:entries:settings/"+upgradeKey)
}

// offline stores a value on a stopped gateway, as a command on the host
// does while the gateway runs without its group.
func offline(t *testing.T, g *group_of_gateways.GroupNode, v string) {
	t.Helper()
	solo := apptest.New(t, apptest.Options{Dir: g.Dir})
	if err := apptest.DatabaseOf(solo.Gateway).Put(context.Background(), upgradeKey, []byte(v)); err != nil {
		t.Fatal(err)
	}
	if err := solo.Stop(); err != nil {
		t.Fatal(err)
	}
}

// replay publishes the value of an entry once more on a gateway, as a new
// record: what a gateway of 0.1.0-alpha.15 does with an entry nobody
// changed after it wrote the value in another order of fields.
func replay(t *testing.T, g *group_of_gateways.GroupNode, entry, v string) {
	t.Helper()
	if _, err := group_of_gateways.NodeOf(g.H).Publish(contract.ClassSettings, contract.EntryID(upgradeKey, entry), contract.NewValue(entry, []byte(v), g.Name), false, time.Time{}); err != nil {
		t.Fatal(err)
	}
}

func upgradeEnds(t *testing.T, a, b *group_of_gateways.GroupNode, want string) {
	t.Helper()
	onBoth(t, []*group_of_gateways.GroupNode{a, b}, upgradeKey, "the gateways do not both store "+want, func(g *group_of_gateways.GroupNode) bool {
		return apptest.SameJSON(kvOf(g, upgradeKey), want)
	})
	staysOnBoth(t, []*group_of_gateways.GroupNode{a, b}, upgradeKey, "the gateways stored "+want, func(g *group_of_gateways.GroupNode) bool {
		return apptest.SameJSON(kvOf(g, upgradeKey), want)
	})
}

func TestUpgradeKeepsAnEditAgainstAReplayOfTheSharedValue(t *testing.T) {
	apptest.Parallel(t)
	a, b := upgradeScene(t)
	oldMarks(t, a, map[string]string{upgradeEntry: upgradeShared, upgradeOther: `{"y":1,"x":2}`})
	const edit = `{"a":{"z":3,"b":2},"c":{"y":1,"x":2}}`
	offline(t, a, edit)
	replay(t, b, upgradeEntry, upgradeShared)
	a.Start(t)
	group_of_gateways.InService(t, a)
	upgradeEnds(t, a, b, edit)
}

// The replay carries the fields in another order than the bytes the old
// note was made of.
func TestUpgradeKeepsAnEditAgainstAReorderedReplay(t *testing.T) {
	apptest.Parallel(t)
	a, b := upgradeScene(t)
	oldMarks(t, a, map[string]string{upgradeEntry: upgradeShared, upgradeOther: `{"y":1,"x":2}`})
	const edit = `{"a":{"z":3,"b":2},"c":{"y":1,"x":2}}`
	offline(t, a, edit)
	replay(t, b, upgradeEntry, `{"b":2,"z":1}`)
	a.Start(t)
	group_of_gateways.InService(t, a)
	upgradeEnds(t, a, b, edit)
}

func TestUpgradeKeepsARemovalAgainstAReplayOfTheSharedValue(t *testing.T) {
	apptest.Parallel(t)
	a, b := upgradeScene(t)
	oldMarks(t, a, map[string]string{upgradeEntry: upgradeShared, upgradeOther: `{"y":1,"x":2}`})
	const edit = `{"c":{"y":1,"x":2}}`
	offline(t, a, edit)
	replay(t, b, upgradeEntry, `{"b":2,"z":1}`)
	a.Start(t)
	group_of_gateways.InService(t, a)
	upgradeEnds(t, a, b, edit)
}

// receivedNotApplied leaves web-1 stopped with a record of web-2 in its
// cluster.db that it never put into its value: web-2 sets the entry to
// winner, and every write of web-1 meets a value that changed meanwhile.
func receivedNotApplied(t *testing.T, a, b *group_of_gateways.GroupNode, winner string) {
	t.Helper()
	a.Start(t)
	group_of_gateways.InService(t, a)
	n := 0
	group_of_gateways.StateOf(a.H).BeforeSharedWrite(func(thing string) {
		if thing != "settings/"+upgradeKey {
			return
		}
		n++
		v := []byte(`{"a":` + upgradeShared + `,"c":{"y":1,"x":2},"n":` + string(rune('0'+n%10)) + `}`)
		if err := apptest.DatabaseOf(a.H.Gateway).Put(context.Background(), upgradeKey, v); err != nil {
			t.Error(err)
		}
	})
	if err := apptest.DatabaseOf(b.H.Gateway).Put(context.Background(), upgradeKey, []byte(`{"a":`+winner+`,"c":{"y":1,"x":2}}`)); err != nil {
		t.Fatal(err)
	}
	a.H.WaitFor("web-1 holds the record of web-2", func() bool {
		v, origin := group_of_gateways.StateOf(a.H).SharedEntryRecord(upgradeKey, upgradeEntry)
		return v == winner && origin == group_of_gateways.NodeOf(b.H).ID()
	})
	if err := a.H.Stop(); err != nil {
		t.Fatal(err)
	}
}

// A gateway that took a record of another gateway into its cluster.db and
// stopped before it put the entry into its value holds the old value under
// an old note. After the upgrade it takes the record. It does not publish
// its old value over it.
func TestUpgradeTakesARecordItReceivedBeforeItStopped(t *testing.T) {
	apptest.Parallel(t)
	a, b := upgradeScene(t)
	const winner = `{"z":9,"b":2}`
	receivedNotApplied(t, a, b, winner)
	offline(t, a, upgradeStart)
	oldMarks(t, a, map[string]string{upgradeEntry: upgradeShared, upgradeOther: `{"y":1,"x":2}`})
	a.Start(t)
	group_of_gateways.InService(t, a)
	upgradeEnds(t, a, b, `{"a":`+winner+`,"c":{"y":1,"x":2}}`)
	if v, origin := group_of_gateways.StateOf(a.H).SharedEntryRecord(upgradeKey, upgradeEntry); v != winner || origin != group_of_gateways.NodeOf(b.H).ID() {
		t.Errorf("the record of the entry is %s of %s, not the one web-2 wrote", v, origin)
	}
}

// The same without an upgrade: the note of the record was lost with the
// process, and the next start takes the record all the same.
func TestStartTakesARecordItReceivedBeforeItStopped(t *testing.T) {
	apptest.Parallel(t)
	a, b := upgradeScene(t)
	const winner = `{"z":9,"b":2}`
	receivedNotApplied(t, a, b, winner)
	offline(t, a, upgradeStart)
	a.Start(t)
	group_of_gateways.InService(t, a)
	upgradeEnds(t, a, b, `{"a":`+winner+`,"c":{"y":1,"x":2}}`)
}

// The old note fits neither what the gateway holds nor the record of the
// group: the gateway changed the entry, and the group did too. Nothing says
// which is later. The group's value stands, and what the gateway held is
// kept in cluster.db (table replaced).
func TestUpgradeKeepsAnEditItCannotPlaceForRecovery(t *testing.T) {
	apptest.Parallel(t)
	a, b := upgradeScene(t)
	const winner = `{"z":9,"b":2}`
	receivedNotApplied(t, a, b, winner)
	const edit = `{"z":3,"b":2}`
	offline(t, a, `{"a":`+edit+`,"c":{"y":1,"x":2}}`)
	oldMarks(t, a, map[string]string{upgradeEntry: upgradeShared, upgradeOther: `{"y":1,"x":2}`})
	a.Start(t)
	group_of_gateways.InService(t, a)
	upgradeEnds(t, a, b, `{"a":`+winner+`,"c":{"y":1,"x":2}}`)
	kept, ok := group_of_gateways.ReplacedKeys(t, a)["settings/"+upgradeKey+" "+upgradeEntry]
	if !ok || string(kept) != edit {
		t.Errorf("the edit of web-1 is not kept in cluster.db (table replaced): %q", kept)
	}
}

// The same for a removal. The gateway removed the entry, and the group
// changed it. There is no value to keep: the removal itself is noted in
// cluster.db (table replaced), so the operator sees that it did not hold.
func TestUpgradeNotesARemovalItCannotPlace(t *testing.T) {
	apptest.Parallel(t)
	a, b := upgradeScene(t)
	const winner = `{"z":9,"b":2}`
	receivedNotApplied(t, a, b, winner)
	offline(t, a, `{"c":{"y":1,"x":2}}`)
	oldMarks(t, a, map[string]string{upgradeEntry: upgradeShared, upgradeOther: `{"y":1,"x":2}`})
	a.Start(t)
	group_of_gateways.InService(t, a)
	upgradeEnds(t, a, b, `{"a":`+winner+`,"c":{"y":1,"x":2}}`)
	kept, ok := group_of_gateways.ReplacedKeys(t, a)["settings/"+upgradeKey+" "+upgradeEntry+" (removed)"]
	if !ok || len(kept) != 0 {
		t.Errorf("the removal of web-1 is not noted in cluster.db (table replaced): found %v, value %q, rows %v", ok, kept, group_of_gateways.ReplacedKeys(t, a))
	}
}

// A gateway keeps, next to its own notes, notes that 0.1.0-alpha.15 reads:
// per entry the hash of the bytes it holds. A gateway that is set back to
// that release then knows what it brought in step.
func TestMarksStayReadableForTheEarlierRelease(t *testing.T) {
	apptest.Parallel(t)
	a, b := upgradeScene(t)
	want := map[string]string{upgradeEntry: byteSum(upgradeShared), upgradeOther: byteSum(`{"y":1,"x":2}`)}
	read := func(g *group_of_gateways.GroupNode) map[string]string {
		var m map[string]string
		_ = json.Unmarshal([]byte(markOf(t, g, "entries:settings/"+upgradeKey)), &m)
		return m
	}
	if got := read(a); len(got) != 2 || got[upgradeEntry] != want[upgradeEntry] || got[upgradeOther] != want[upgradeOther] {
		t.Errorf("web-1 does not hold the notes 0.1.0-alpha.15 reads: %v, want %v", got, want)
	}
	// web-2 took the entries; its notes are hashes of bytes too.
	b.H.WaitFor("web-2 noted the value as in step", func() bool { return len(group_of_gateways.StateOf(b.H).MarksForEarlierRelease(upgradeKey)) == 2 })
	for k, m := range group_of_gateways.StateOf(b.H).MarksForEarlierRelease(upgradeKey) {
		if len(m) != 64 {
			t.Errorf("web-2 holds a note of %s that 0.1.0-alpha.15 does not read: %s", k, m)
		}
	}
}

// A gateway was set back to 0.1.0-alpha.15 and upgraded again. The earlier
// release brought an entry in step with another value and wrote its own
// note; the note of the later build still names the value from before. The
// gateway goes by the note of the earlier release: nothing changed on it
// since, so it takes a record it received and never applied. Going by its
// own old note it read its value as a change and published it over the
// record.
func TestUpgradeAfterARollbackGoesByTheNotesOfTheEarlierRelease(t *testing.T) {
	apptest.Parallel(t)
	a, b := upgradeScene(t)
	const winner = `{"z":9,"b":2}`
	receivedNotApplied(t, a, b, winner)
	const between = `{"z":5,"b":2}`
	offline(t, a, `{"a":`+between+`,"c":{"y":1,"x":2}}`)
	earlierReleaseRan(t, a, map[string]string{upgradeEntry: between, upgradeOther: `{"y":1,"x":2}`})
	a.Start(t)
	group_of_gateways.InService(t, a)
	upgradeEnds(t, a, b, `{"a":`+winner+`,"c":{"y":1,"x":2}}`)
	if v, origin := group_of_gateways.StateOf(a.H).SharedEntryRecord(upgradeKey, upgradeEntry); v != winner || origin != group_of_gateways.NodeOf(b.H).ID() {
		t.Errorf("the record of the entry is %s of %s, not the one web-2 wrote", v, origin)
	}
}

// The read of the records of the group fails at the first round in step.
// The gateway reads them again with the next round and takes the record it
// received before it stopped. It used to count the thing as taken, and the
// record waited for the repair.
func TestStartTakesARecordAfterTheRecordsWereNotRead(t *testing.T) {
	apptest.Parallel(t)
	a, b := upgradeScene(t)
	const winner = `{"z":9,"b":2}`
	receivedNotApplied(t, a, b, winner)
	offline(t, a, upgradeStart)
	var failed func() int
	a.BeforeLoops = func(x *core.Gateway) {
		failed = group_of_gateways.ClusterOf(x).FailClassState("settings/"+upgradeKey, 1)
	}
	a.Start(t)
	group_of_gateways.InService(t, a)
	upgradeEnds(t, a, b, `{"a":`+winner+`,"c":{"y":1,"x":2}}`)
	if n := failed(); n != 1 {
		t.Fatalf("the read of the records failed %d times, not once: the test did not reach the round it is about", n)
	}
	if n := group_of_gateways.StateOf(a.H).StateRepairs(); n != 0 {
		t.Errorf("web-1 needed %d repairs", n)
	}
}

// markOf reads a mark from the cluster.db of a gateway that is stopped.
func markOf(t *testing.T, g *group_of_gateways.GroupNode, key string) string {
	t.Helper()
	db, err := sql.Open("sqlite", "file:"+filepath.Join(g.ClusterDir(), "cluster.db")+"?mode=ro")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var v []byte
	if err := db.QueryRow(`SELECT v FROM meta WHERE k = ?`, "mark:"+key).Scan(&v); err != nil {
		t.Fatalf("mark %s: %v", key, err)
	}
	return string(v)
}

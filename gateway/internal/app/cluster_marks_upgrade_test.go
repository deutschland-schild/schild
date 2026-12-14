//go:build !release

package app_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"testing"
	"time"

	contract "github.com/deutschland-schild/schild/contract/cluster"
	"github.com/deutschland-schild/schild/gateway/internal/app"
	"github.com/deutschland-schild/schild/gateway/internal/apptest"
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
func upgradeScene(t *testing.T) (a, b *groupNode) {
	t.Helper()
	a, b = pair(t)
	inService(t, a, b)
	if err := a.h.App.Store.Put(context.Background(), upgradeKey, []byte(upgradeStart)); err != nil {
		t.Fatal(err)
	}
	b.h.WaitFor("web-2 holds the value", func() bool { return kvOf(b, upgradeKey) != "" })
	a.h.WaitFor("web-1 noted the value as in step", func() bool {
		var m map[string]string
		_ = json.Unmarshal([]byte(a.h.App.Cluster.Mark("entries:settings/"+upgradeKey)), &m)
		return len(m) == 2
	})
	if err := a.h.Stop(); err != nil {
		t.Fatal(err)
	}
	return a, b
}

// oldMarks writes the notes of a stopped gateway the way 0.1.0-alpha.15
// wrote them: per entry the hash of the bytes it held.
func oldMarks(t *testing.T, g *groupNode, entries map[string]string) {
	t.Helper()
	m := map[string]string{}
	for k, v := range entries {
		m[k] = byteSum(v)
	}
	raw, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	execCluster(t, g.clusterDir(), `UPDATE meta SET v = ? WHERE k = ?`, string(raw), "mark:entries:settings/"+upgradeKey)
}

// offline stores a value on a stopped gateway, as a command on the host
// does while the gateway runs without its group.
func offline(t *testing.T, g *groupNode, v string) {
	t.Helper()
	solo := apptest.New(t, apptest.Options{Dir: g.dir})
	if err := solo.App.Store.Put(context.Background(), upgradeKey, []byte(v)); err != nil {
		t.Fatal(err)
	}
	if err := solo.Stop(); err != nil {
		t.Fatal(err)
	}
}

// replay publishes the value of an entry once more on a gateway, as a new
// record: what a gateway of 0.1.0-alpha.15 does with an entry nobody
// changed after it wrote the value in another order of fields.
func replay(t *testing.T, g *groupNode, entry, v string) {
	t.Helper()
	if _, err := g.h.App.Cluster.Publish(contract.ClassSettings, contract.EntryID(upgradeKey, entry), contract.NewValue(entry, []byte(v), g.name), false, time.Time{}); err != nil {
		t.Fatal(err)
	}
}

func upgradeEnds(t *testing.T, a, b *groupNode, want string) {
	t.Helper()
	onBoth(t, []*groupNode{a, b}, upgradeKey, "the gateways do not both store "+want, func(g *groupNode) bool {
		return sameJSON(kvOf(g, upgradeKey), want)
	})
	staysOnBoth(t, []*groupNode{a, b}, upgradeKey, "the gateways stored "+want, func(g *groupNode) bool {
		return sameJSON(kvOf(g, upgradeKey), want)
	})
}

func TestUpgradeKeepsAnEditAgainstAReplayOfTheSharedValue(t *testing.T) {
	app.Parallel(t)
	a, b := upgradeScene(t)
	oldMarks(t, a, map[string]string{upgradeEntry: upgradeShared, upgradeOther: `{"y":1,"x":2}`})
	const edit = `{"a":{"z":3,"b":2},"c":{"y":1,"x":2}}`
	offline(t, a, edit)
	replay(t, b, upgradeEntry, upgradeShared)
	a.start(t)
	inService(t, a)
	upgradeEnds(t, a, b, edit)
}

// The replay carries the fields in another order than the bytes the old
// note was made of.
func TestUpgradeKeepsAnEditAgainstAReorderedReplay(t *testing.T) {
	app.Parallel(t)
	a, b := upgradeScene(t)
	oldMarks(t, a, map[string]string{upgradeEntry: upgradeShared, upgradeOther: `{"y":1,"x":2}`})
	const edit = `{"a":{"z":3,"b":2},"c":{"y":1,"x":2}}`
	offline(t, a, edit)
	replay(t, b, upgradeEntry, `{"b":2,"z":1}`)
	a.start(t)
	inService(t, a)
	upgradeEnds(t, a, b, edit)
}

func TestUpgradeKeepsARemovalAgainstAReplayOfTheSharedValue(t *testing.T) {
	app.Parallel(t)
	a, b := upgradeScene(t)
	oldMarks(t, a, map[string]string{upgradeEntry: upgradeShared, upgradeOther: `{"y":1,"x":2}`})
	const edit = `{"c":{"y":1,"x":2}}`
	offline(t, a, edit)
	replay(t, b, upgradeEntry, `{"b":2,"z":1}`)
	a.start(t)
	inService(t, a)
	upgradeEnds(t, a, b, edit)
}

// receivedNotApplied leaves web-1 stopped with a record of web-2 in its
// cluster.db that it never put into its value: web-2 sets the entry to
// winner, and every write of web-1 meets a value that changed meanwhile.
func receivedNotApplied(t *testing.T, a, b *groupNode, winner string) {
	t.Helper()
	a.start(t)
	inService(t, a)
	n := 0
	a.h.App.BeforeSharedWrite(func(thing string) {
		if thing != "settings/"+upgradeKey {
			return
		}
		n++
		v := []byte(`{"a":` + upgradeShared + `,"c":{"y":1,"x":2},"n":` + string(rune('0'+n%10)) + `}`)
		if err := a.h.App.Store.Put(context.Background(), upgradeKey, v); err != nil {
			t.Error(err)
		}
	})
	if err := b.h.App.Store.Put(context.Background(), upgradeKey, []byte(`{"a":`+winner+`,"c":{"y":1,"x":2}}`)); err != nil {
		t.Fatal(err)
	}
	a.h.WaitFor("web-1 holds the record of web-2", func() bool {
		v, origin := a.h.App.SharedEntryRecord(upgradeKey, upgradeEntry)
		return v == winner && origin == b.h.App.Cluster.ID()
	})
	if err := a.h.Stop(); err != nil {
		t.Fatal(err)
	}
}

// A gateway that took a record of another gateway into its cluster.db and
// stopped before it put the entry into its value holds the old value under
// an old note. After the upgrade it takes the record. It does not publish
// its old value over it.
func TestUpgradeTakesARecordItReceivedBeforeItStopped(t *testing.T) {
	app.Parallel(t)
	a, b := upgradeScene(t)
	const winner = `{"z":9,"b":2}`
	receivedNotApplied(t, a, b, winner)
	offline(t, a, upgradeStart)
	oldMarks(t, a, map[string]string{upgradeEntry: upgradeShared, upgradeOther: `{"y":1,"x":2}`})
	a.start(t)
	inService(t, a)
	upgradeEnds(t, a, b, `{"a":`+winner+`,"c":{"y":1,"x":2}}`)
	if v, origin := a.h.App.SharedEntryRecord(upgradeKey, upgradeEntry); v != winner || origin != b.h.App.Cluster.ID() {
		t.Errorf("the record of the entry is %s of %s, not the one web-2 wrote", v, origin)
	}
}

// The same without an upgrade: the note of the record was lost with the
// process, and the next start takes the record all the same.
func TestStartTakesARecordItReceivedBeforeItStopped(t *testing.T) {
	app.Parallel(t)
	a, b := upgradeScene(t)
	const winner = `{"z":9,"b":2}`
	receivedNotApplied(t, a, b, winner)
	offline(t, a, upgradeStart)
	a.start(t)
	inService(t, a)
	upgradeEnds(t, a, b, `{"a":`+winner+`,"c":{"y":1,"x":2}}`)
}

// The old note fits neither what the gateway holds nor the record of the
// group: the gateway changed the entry, and the group did too. Nothing says
// which is later. The group's value stands, and what the gateway held is
// kept in cluster.db (table replaced).
func TestUpgradeKeepsAnEditItCannotPlaceForRecovery(t *testing.T) {
	app.Parallel(t)
	a, b := upgradeScene(t)
	const winner = `{"z":9,"b":2}`
	receivedNotApplied(t, a, b, winner)
	const edit = `{"z":3,"b":2}`
	offline(t, a, `{"a":`+edit+`,"c":{"y":1,"x":2}}`)
	oldMarks(t, a, map[string]string{upgradeEntry: upgradeShared, upgradeOther: `{"y":1,"x":2}`})
	a.start(t)
	inService(t, a)
	upgradeEnds(t, a, b, `{"a":`+winner+`,"c":{"y":1,"x":2}}`)
	kept, ok := replacedKeys(t, a)["settings/"+upgradeKey+" "+upgradeEntry]
	if !ok || string(kept) != edit {
		t.Errorf("the edit of web-1 is not kept in cluster.db (table replaced): %q", kept)
	}
}

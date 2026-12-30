//go:build !release

package test

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	contract "github.com/deutschland-schild/schild/contract/cluster"
	"github.com/deutschland-schild/schild/gateway/internal/apptest"
	"github.com/deutschland-schild/schild/gateway/internal/apptest/group_of_gateways"
)

// An account that was deleted stays deleted, whatever a gateway changed of it later that knew
// nothing of the deletion (contracts/cluster.md section 3).

func insertUser(t *testing.T, g *group_of_gateways.GroupNode, name, hash string, created int64) {
	t.Helper()
	if _, err := apptest.DatabaseOf(g.H.Gateway).DB().Exec(`INSERT INTO users(name, hash, role, created_ms) VALUES(?, ?, 'admin', ?)`, name, hash, created); err != nil {
		t.Fatal(err)
	}
}

func setHash(t *testing.T, g *group_of_gateways.GroupNode, name, hash string) {
	t.Helper()
	if _, err := apptest.DatabaseOf(g.H.Gateway).DB().Exec(`UPDATE users SET hash = ? WHERE name = ?`, hash, name); err != nil {
		t.Fatal(err)
	}
}

func createdOf(t *testing.T, g *group_of_gateways.GroupNode, name string) (ms int64) {
	t.Helper()
	if err := apptest.DatabaseOf(g.H.Gateway).DB().QueryRow(`SELECT created_ms FROM users WHERE name = ?`, name).Scan(&ms); err != nil {
		t.Fatal(err)
	}
	return ms
}

// publishAccount writes the record of an account as its gateway does when somebody changed it.
func publishAccount(t *testing.T, g *group_of_gateways.GroupNode, name, hash string, created int64) {
	t.Helper()
	key := fmt.Sprintf("[%q]", name)
	row := fmt.Sprintf("[%q,%q,%q,%d]", name, hash, "admin", created)
	if _, err := group_of_gateways.NodeOf(g.H).Publish(contract.ClassLogins, contract.EntryID("users", key), contract.NewValue(key, []byte(row), g.Name), false, time.Time{}); err != nil {
		t.Fatal(err)
	}
}

func TestADeletedAccountDoesNotComeBackThroughALaterChange(t *testing.T) {
	for _, c := range []struct {
		name string
		// change is what a person does on web-2, which knows nothing of the deletion.
		change func(t *testing.T, b *group_of_gateways.GroupNode, created int64)
		// kept: the change never was a record, so web-2 keeps it in cluster.db.
		kept bool
	}{
		{"the change has left", func(t *testing.T, b *group_of_gateways.GroupNode, created int64) {
			publishAccount(t, b, "admin", "changed", created)
		}, false},
		{"the change has not left", func(t *testing.T, b *group_of_gateways.GroupNode, _ int64) { setHash(t, b, "admin", "changed") }, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			a, b := group_of_gateways.Pair(t)
			nodes := []*group_of_gateways.GroupNode{a, b}
			group_of_gateways.InService(t, a, b)
			created := time.Now().UnixMilli()
			insertUser(t, a, "admin", "first", created)
			insertUser(t, a, "other", "first", created)
			b.H.WaitFor("web-2 has the accounts", func() bool { return usersOf(b) == "admin other" })
			if err := b.H.Stop(); err != nil {
				t.Fatal(err)
			}
			removeUser(t, a, "admin")
			a.H.WaitFor("web-1 published the removal", func() bool { return hasRecord(a, contract.ClassLogins, "users", `["admin"]`, true) })
			if err := a.H.Stop(); err != nil {
				t.Fatal(err)
			}
			b.Start(t)
			time.Sleep(1100 * time.Millisecond)
			c.change(t, b, created)
			setHash(t, b, "other", "changed")
			time.Sleep(time.Second)
			a.Start(t)
			group_of_gateways.InService(t, a, b)
			for _, g := range nodes {
				g.H.WaitFor(g.Name+" has the other account alone", func() bool { return usersOf(g) == "other" })
			}
			comesToRest(t, a, b)
			if usersOf(a) != "other" || usersOf(b) != "other" {
				t.Errorf("the deleted account came back: web-1 %q, web-2 %q", usersOf(a), usersOf(b))
			}
			kept := false
			for key := range group_of_gateways.ReplacedKeys(t, b) {
				kept = kept || strings.Contains(key, `["admin"]`)
			}
			if kept != c.kept {
				t.Errorf("web-2 kept the change it gave up: %v, want %v", kept, c.kept)
			}
			// The same name again is a new account, on every gateway.
			insertUser(t, b, "admin", "new", time.Now().UnixMilli())
			for _, g := range nodes {
				g.H.WaitFor(g.Name+" has the new account", func() bool { return usersOf(g) == "admin other" })
			}
		})
	}
}

// The account is deleted on web-1 in a moment in which nothing leaves it: web-1 stops. Meanwhile
// it is changed on web-2.
func TestADeletionThatHasNotLeftStandsAgainstAChange(t *testing.T) {
	a, b := group_of_gateways.Pair(t)
	nodes := []*group_of_gateways.GroupNode{a, b}
	group_of_gateways.InService(t, a, b)
	insertUser(t, a, "admin", "first", time.Now().UnixMilli())
	insertUser(t, a, "again", "first", time.Now().UnixMilli())
	b.H.WaitFor("web-2 has the accounts", func() bool { return usersOf(b) == "admin again" })
	time.Sleep(time.Second)
	if err := a.H.Stop(); err != nil {
		t.Fatal(err)
	}
	solo := apptest.New(t, apptest.Options{Dir: a.Dir})
	if _, err := apptest.DatabaseOf(solo.Gateway).DB().Exec(`DELETE FROM users`); err != nil {
		t.Fatal(err)
	}
	if err := solo.Stop(); err != nil {
		t.Fatal(err)
	}
	setHash(t, b, "admin", "changed")
	time.Sleep(1500 * time.Millisecond)
	a.Start(t)
	group_of_gateways.InService(t, a, b)
	for _, g := range nodes {
		g.H.WaitFor(g.Name+" has no account", func() bool { return usersOf(g) == "" })
	}
	comesToRest(t, a, b)
}

// The clock of the gateway where the account is created again is behind. The new account holds
// all the same, and a change of the old one does not count against it.
func TestAnAccountCreatedAgainWithAClockThatIsBehind(t *testing.T) {
	a, b := group_of_gateways.Pair(t)
	nodes := []*group_of_gateways.GroupNode{a, b}
	group_of_gateways.InService(t, a, b)
	insertUser(t, a, "admin", "first", time.Now().UnixMilli())
	b.H.WaitFor("web-2 has the account", func() bool { return usersOf(b) == "admin" })
	time.Sleep(time.Second)
	removeUser(t, a, "admin")
	b.H.WaitFor("web-2 dropped it", func() bool { return usersOf(b) == "" })
	time.Sleep(time.Second)
	behind := time.Now().Add(-50 * time.Second).UnixMilli()
	insertUser(t, b, "admin", "new", behind)
	for _, g := range nodes {
		g.H.WaitFor(g.Name+" has the new account", func() bool { return usersOf(g) == "admin" && createdOf(t, g, "admin") > behind })
	}
	if createdOf(t, a, "admin") != createdOf(t, b, "admin") {
		t.Error("the gateways have different times for the new account")
	}
	comesToRest(t, a, b)
	if !strings.Contains(usersOf(a), "admin") || !strings.Contains(usersOf(b), "admin") {
		t.Errorf("the account created again is gone: web-1 %q, web-2 %q", usersOf(a), usersOf(b))
	}
}

// web-2 enters the group with accounts of its own. One was deleted in the group after web-2 made
// it, one before.
func TestAGatewayEntersWithDeletedAccounts(t *testing.T) {
	nodes := group_of_gateways.NewGroup(t, "web-1", "web-2")
	a, b := nodes[0], nodes[1]
	solo := apptest.New(t, apptest.Options{Dir: b.Dir})
	now := time.Now()
	for name, created := range map[string]time.Time{"old": now.Add(-2 * time.Hour), "new": now.Add(time.Minute)} {
		if _, err := apptest.DatabaseOf(solo.Gateway).DB().Exec(`INSERT INTO users(name, hash, role, created_ms) VALUES(?, 'of web-2', 'admin', ?)`, name, created.UnixMilli()); err != nil {
			t.Fatal(err)
		}
	}
	if err := solo.Stop(); err != nil {
		t.Fatal(err)
	}
	a.Peers = []string{a.Addr} // the first gateway: it waits for nobody
	a.Start(t)
	group_of_gateways.InService(t, a)
	for _, name := range []string{"old", "new"} {
		insertUser(t, a, name, "of web-1", now.Add(-time.Hour).UnixMilli())
		a.H.WaitFor("web-1 published "+name, func() bool { return hasRecord(a, contract.ClassLogins, "users", fmt.Sprintf("[%q]", name), false) })
	}
	time.Sleep(time.Second)
	for _, name := range []string{"old", "new"} {
		removeUser(t, a, name)
		a.H.WaitFor("web-1 published the removal of "+name, func() bool { return hasRecord(a, contract.ClassLogins, "users", fmt.Sprintf("[%q]", name), true) })
	}
	b.Start(t)
	group_of_gateways.InService(t, a, b)
	for _, g := range nodes {
		g.H.WaitFor(g.Name+" has the new account alone", func() bool { return usersOf(g) == "new" })
	}
	comesToRest(t, a, b)
}

// The contract names the place of created_ms in a row. It has to be the one of the tables.
func TestTheContractKnowsWhereARowSaysWhenItWasCreated(t *testing.T) {
	h := apptest.New(t, apptest.Options{})
	for _, table := range []string{"users", "agent_tokens"} {
		rows, err := apptest.DatabaseOf(h.Gateway).DB().Query(`SELECT name FROM pragma_table_info(?) ORDER BY cid`, table)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		var row []any
		for rows.Next() {
			var column string
			if err := rows.Scan(&column); err != nil {
				t.Fatal(err)
			}
			if column == "created_ms" {
				row = append(row, 4711)
			} else {
				row = append(row, column)
			}
		}
		raw, _ := json.Marshal(row)
		if ms, ok := contract.CreatedOfRow(table, raw); !ok || ms != 4711 {
			t.Errorf("%s: the contract reads the time of creation at another place of %s", table, raw)
		}
	}
}

// web-1 is upgraded, web-2 still runs the earlier release, for which the later change wins. The
// deletion made on web-1 holds on both, and the two come to rest.
func TestMixedVersionDeletedAccountStaysDeleted(t *testing.T) {
	old := os.Getenv("SCHILD_OLD_APP_TEST")
	if old == "" {
		t.Skip("SCHILD_OLD_APP_TEST is not set (scripts/mixed-version-test.sh)")
	}
	nodes := group_of_gateways.NewGroup(t, "web-1", "web-2")
	a := nodes[0]
	dir := mixedDirs(t, nodes)
	// Both ran the earlier release and share an account; both are stopped.
	p := startOld(t, old, "TestMixedOldAccount", dir, a)
	p.wait("ready")
	a.Start(t)
	if usersOf(a) != "admin" {
		t.Fatalf("web-1 has the accounts %q", usersOf(a))
	}
	key := `["admin"]`
	if _, err := group_of_gateways.NodeOf(a.H).Publish(contract.ClassLogins, contract.EntryID("users", key), contract.Value{K: key, Node: a.Name}, true, contract.RemovalExpires(time.Now())); err != nil {
		t.Fatal(err)
	}
	if err := a.H.Stop(); err != nil {
		t.Fatal(err)
	}
	time.Sleep(1100 * time.Millisecond)
	p.tell("deleted") // web-2 starts alone and changes the account
	p.wait("changed")
	a.Start(t)
	group_of_gateways.InService(t, a)
	a.H.WaitFor("web-1 dropped the account", func() bool { return usersOf(a) == "" })
	a.H.WaitFor("web-1 finds the logins of web-2 the same", func() bool { return sharedStateOf(a, "web-2")["logins"] == "same" })
	rounds := group_of_gateways.StateOf(a.H).SharedRounds()
	time.Sleep(3 * time.Second)
	if n := group_of_gateways.StateOf(a.H).SharedRounds() - rounds; n > 4 {
		t.Errorf("the two do not come to rest, %d rounds in 3 s", n)
	}
	if usersOf(a) != "" {
		t.Errorf("web-1 has the accounts %q", usersOf(a))
	}
	p.finish()
	if got := p.read("result"); got != "0" {
		t.Errorf("web-2 on the earlier release has %s accounts", got)
	}
}

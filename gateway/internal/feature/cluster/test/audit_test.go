//go:build !release

package test

import (
	"context"
	"testing"
	"time"

	"github.com/deutschland-schild/schild/gateway/internal/apptest"
	"github.com/deutschland-schild/schild/gateway/internal/apptest/group_of_gateways"
	"github.com/deutschland-schild/schild/gateway/internal/feature/audit_log"
	clusterimpl "github.com/deutschland-schild/schild/gateway/internal/feature/cluster/impl"
	"github.com/deutschland-schild/schild/gateway/internal/feature/storage"
	"github.com/deutschland-schild/schild/gateway/internal/feature/storage/retention"
)

// auditOf is how many entries a node holds for a subject or, with an
// action, of that action.
func auditOf(t *testing.T, g *group_of_gateways.GroupNode, f audit_log.Filter) int {
	t.Helper()
	items, _, err := apptest.AuditLogOf(g.H.Gateway).List(context.Background(), f, "", 0)
	if err != nil {
		t.Fatal(err)
	}
	return len(items)
}

// The audit log of a group (contracts/audit.md section 9): an entry is once
// on every node; a node that joins later has the entries of a node that is
// gone from a third; after a cut every entry is once on every node; and
// what is too old for a node's audit_log.keep_days is not taken there.
func TestGroupAuditLogIsOnceOnEveryNode(t *testing.T) {
	nodes := group_of_gateways.NewGroup(t, "web-1", "web-2", "web-3")
	a, b, c := nodes[0], nodes[1], nodes[2]
	c.MoreSettings = map[string]string{"audit_log": `{"keep_days": 1}`}
	a.Start(t)
	a.H.WaitFor("the mesh of web-1 listens", func() bool { return group_of_gateways.NodeOf(a.H).Addr() != "" })
	b.Start(t)
	holds := func(g *group_of_gateways.GroupNode, subject string, n int) {
		t.Helper()
		g.H.WaitFor(g.Name+" holds the entry "+subject, func() bool { return auditOf(t, g, audit_log.Filter{SubjectID: subject}) == n })
	}
	a.WriteAudit(t, "al_old", time.Now().Add(-72*time.Hour))
	a.WriteAudit(t, "al_1", time.Time{})
	holds(b, "al_old", 1)
	holds(b, "al_1", 1)

	// web-1 is gone before web-3 ever runs: web-3 has its entries from web-2.
	if err := a.H.Stop(); err != nil {
		t.Fatal(err)
	}
	c.Start(t)
	holds(c, "al_1", 1)

	// Both sides of a cut write.
	b.WriteAudit(t, "al_2", time.Time{})
	c.WriteAudit(t, "al_3", time.Time{})
	a.Start(t)
	a.WriteAudit(t, "al_4", time.Time{})
	for _, g := range nodes {
		for _, subject := range []string{"al_1", "al_2", "al_3", "al_4"} {
			holds(g, subject, 1)
		}
		g.H.WaitFor(g.Name+" holds the start of every log", func() bool { return auditOf(t, g, audit_log.Filter{Action: "audit.start"}) == 3 })
	}
	// A change that arrives from another node writes no entry there: the
	// setting is changed on web-2 by a call, and every node holds the one
	// entry of web-2.
	days := 11
	call := audit_log.WithOrigin(context.Background(), audit_log.Origin{Operation: "dashboard:updateSettings", Actor: audit_log.Dashboard("admin", "0a1b2c3d")})
	if err := b.H.Module[storage.Storage]().ChangeRetention(call, retention.RetentionRuntimeConfig{EventsDays: &days}); err != nil {
		t.Fatal(err)
	}
	for _, g := range nodes {
		g.H.WaitFor(g.Name+" holds the setting of web-2 and its entry", func() bool {
			return g.H.Module[storage.Storage]().Retention().EventsDays == days && auditOf(t, g, audit_log.Filter{Action: "settings.set"}) == 1
		})
	}
	// Every node was asked by every node now. What is older than
	// audit_log.keep_days of web-3 was offered to it with the rest and is not
	// there; nothing arrived twice anywhere.
	time.Sleep(1500 * time.Millisecond)
	for _, g := range nodes {
		want := 1
		if g == c {
			want = 0
		}
		if got := auditOf(t, g, audit_log.Filter{SubjectID: "al_old"}); got != want {
			t.Errorf("%s holds the entry of three days ago %d times, want %d", g.Name, got, want)
		}
		for _, subject := range []string{"al_1", "al_2", "al_3", "al_4"} {
			if got := auditOf(t, g, audit_log.Filter{SubjectID: subject}); got != 1 {
				t.Errorf("%s holds %s %d times", g.Name, subject, got)
			}
		}
		if got := auditOf(t, g, audit_log.Filter{Action: "settings.set"}); got != 1 {
			t.Errorf("%s holds %d entries of the one change of a setting", g.Name, got)
		}
		if got := auditOf(t, g, audit_log.Filter{Action: "audit.start"}); got != 3 {
			t.Errorf("%s holds %d entries audit.start, want one per node", g.Name, got)
		}
		if n := apptest.AuditLogOf(g.H.Gateway).Counters(); n.Differing != 0 || n.Skipped != 0 {
			t.Errorf("%s: %d entries with another content, %d that did not pass", g.Name, n.Differing, n.Skipped)
		}
	}
	// The group is quiet now, so nobody asks by itself: the head of web-1
	// says that there is news, and the others ask at once.
	start := time.Now()
	a.WriteAudit(t, "al_5", time.Time{})
	holds(b, "al_5", 1)
	holds(c, "al_5", 1)
	if d := time.Since(start); d > 3*time.Second {
		t.Errorf("an entry of web-1 took %s to reach the others", d.Round(10*time.Millisecond))
	}
}

// A member of the build before this one does not know the kind `audit`: it
// is asked now and then, not every second, and everything else goes on.
func TestGroupAuditAsksANodeOfTheBuildBeforeWithoutHarm(t *testing.T) {
	nodes := group_of_gateways.NewGroup(t, "web-1", "web-2")
	a, b := nodes[0], nodes[1]
	undo := clusterimpl.StartAsBuildBefore()
	a.Start(t)
	undo()
	a.H.WaitFor("the mesh of web-1 listens", func() bool { return group_of_gateways.NodeOf(a.H).Addr() != "" })
	b.Start(t)
	b.WriteAudit(t, "al_1", time.Time{})
	b.H.WaitFor("web-2 asked web-1 for its audit log", func() bool { return group_of_gateways.StateOf(b.H).AuditAsks() >= 1 })
	asked := group_of_gateways.StateOf(b.H).AuditAsks()
	time.Sleep(4 * time.Second)
	if more := group_of_gateways.StateOf(b.H).AuditAsks() - asked; more > 1 {
		t.Errorf("web-2 asked a member that does not know the kind %d times in 4 s", more)
	}
	if n := group_of_gateways.StateOf(a.H).AuditAsks(); n != 0 {
		t.Errorf("the node of the build before asked for the audit log %d times", n)
	}
	// The events of the older node still arrive.
	const ip = "203.0.113.201"
	if resp := a.H.Visit("GET", attack, ip, "", ""); resp.StatusCode == 200 {
		t.Fatal("the attack passed on web-1")
	}
	b.H.WaitFor("web-2 holds the event of web-1", func() bool { return eventsOf(t, b, ip) >= 1 })
}

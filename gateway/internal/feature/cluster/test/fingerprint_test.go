//go:build !release

package test

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/deutschland-schild/schild/contract/allow"
	"github.com/deutschland-schild/schild/contract/author"
	"github.com/deutschland-schild/schild/contract/decisions"
	"github.com/deutschland-schild/schild/gateway/internal/apptest"
	"github.com/deutschland-schild/schild/gateway/internal/apptest/group_of_gateways"
	clusterimpl "github.com/deutschland-schild/schild/gateway/internal/feature/cluster/impl"
	"github.com/deutschland-schild/schild/gateway/internal/feature/storage/store"
)

func sharedStateOf(g *group_of_gateways.GroupNode, member string) map[string]string {
	for _, m := range group_of_gateways.ClusterOf(g.H.Gateway).Status().Members {
		if m.Name == member {
			return m.SharedState
		}
	}
	return nil
}

func allSame(st map[string]string) bool {
	if len(st) != 4 {
		return false
	}
	for _, v := range st {
		if v != "same" {
			return false
		}
	}
	return true
}

// Two nodes in step tell each other the same hashes of what is in force,
// also after blocks, settings, an allowlist entry and a login changed.
func TestNodesInStepHaveTheSameStateHashes(t *testing.T) {
	t.Cleanup(clusterimpl.SetStateDiffTimes(2*time.Second, 5*time.Second, 5*time.Second))
	a, b := group_of_gateways.Pair(t)
	ctx := context.Background()
	a.H.Login()
	a.Block("203.0.113.210", decisions.IncidentOfRecord("S-HASH"), 15*time.Minute)
	if err := apptest.DatabaseOf(a.H.Gateway).Put(ctx, "future_hash_v1", []byte(`{"b":1,"a":[1,2]}`)); err != nil {
		t.Fatal(err)
	}
	if code, body := a.H.API("POST", "/allowlist", map[string]any{"ip": "203.0.113.211", "label": "hash", "level": "no_block"}); code != 201 {
		t.Fatalf("allowlist: %d %s", code, body)
	}
	b.H.WaitFor("web-2 holds what web-1 set", func() bool {
		return b.Blocked("203.0.113.210") == decisions.IncidentOfRecord("S-HASH") && kvOf(b, "future_hash_v1") != "" && allowed(b, "203.0.113.211")
	})
	for _, g := range []*group_of_gateways.GroupNode{a, b} {
		other := a.Name
		if g == a {
			other = b.Name
		}
		g.H.WaitFor(g.Name+" sees the same state on "+other, func() bool { return allSame(sharedStateOf(g, other)) })
	}
	// It stays that way: no difference is named and nothing is repaired.
	time.Sleep(12 * time.Second)
	for _, g := range []*group_of_gateways.GroupNode{a, b} {
		if group_of_gateways.StateOf(g.H).StateDiffers() || group_of_gateways.StateOf(g.H).StateRepairs() != 0 || slices.Contains(group_of_gateways.ClusterOf(g.H.Gateway).Reasons(), "cluster_state_differs") {
			t.Fatalf("%s names a difference or repaired although the nodes are in step (repairs %d)", g.Name, group_of_gateways.StateOf(g.H).StateRepairs())
		}
	}
}

// A node that holds another value than the group and believes it is in
// step is found by the hashes, named on the overview and brought back.
func TestANodeThatDidNotApplyAChangeIsFoundAndRepaired(t *testing.T) {
	t.Cleanup(clusterimpl.SetStateDiffTimes(2*time.Second, 5*time.Second, 5*time.Second))
	a, b := group_of_gateways.Pair(t)
	ctx := context.Background()
	if err := apptest.DatabaseOf(a.H.Gateway).Put(ctx, "future_repair_v1", []byte(`{"mode":"group"}`)); err != nil {
		t.Fatal(err)
	}
	b.H.WaitFor("web-2 holds the value of web-1", func() bool { return apptest.SameJSON(kvOf(b, "future_repair_v1"), `{"mode":"group"}`) })
	a.H.WaitFor("web-1 sees the same state on web-2", func() bool { return allSame(sharedStateOf(a, b.Name)) })

	if err := group_of_gateways.StateOf(b.H).BreakSharedKey(ctx, "future_repair_v1", []byte(`{"mode":"only-here"}`)); err != nil {
		t.Fatal(err)
	}
	a.H.WaitFor("web-1 shows that the settings of web-2 differ", func() bool { return sharedStateOf(a, b.Name)["settings"] == "differs" })
	if st := sharedStateOf(a, b.Name); st["blocks"] != "same" || st["logins"] != "same" {
		t.Errorf("only the settings differ, shown: %v", st)
	}
	b.H.WaitFor("the overview of web-2 names the difference", func() bool {
		return slices.Contains(group_of_gateways.ClusterOf(b.H.Gateway).Reasons(), "cluster_state_differs")
	})
	b.H.WaitFor("web-2 holds the group's value again", func() bool { return apptest.SameJSON(kvOf(b, "future_repair_v1"), `{"mode":"group"}`) })
	if got := kvOf(a, "future_repair_v1"); !apptest.SameJSON(got, `{"mode":"group"}`) {
		t.Fatalf("the repair changed the value of the node that was right: %s", got)
	}
	for _, g := range []*group_of_gateways.GroupNode{a, b} {
		g.H.WaitFor(g.Name+" names no difference any more", func() bool {
			return !group_of_gateways.StateOf(g.H).StateDiffers() && allSame(sharedStateOf(g, map[bool]string{true: b.Name, false: a.Name}[g == a]))
		})
	}
}

// Under a steady stream of changes nothing differs: a change is on every
// node within a second, so no node may read another as "differs", name a
// difference on the overview or repair (third lab measurement, S1: with one
// change every 0.6 s a fifth of the member views read "differs" and the
// nodes repaired several times a minute, taking nothing. A node compared a
// member's hashes of up to 5 s ago with its own of now).
func TestSteadyStreamOfChangesIsNoDifference(t *testing.T) {
	t.Cleanup(clusterimpl.SetStateDiffTimes(2*time.Second, 5*time.Second, 5*time.Second))
	nodes := trio(t)
	for _, g := range nodes {
		g.H.Login()
	}
	for _, g := range nodes {
		g := g
		g.H.WaitFor(g.Name+" is in step", func() bool { return group_of_gateways.ClusterOf(g.H.Gateway).InService() })
	}
	ctx := context.Background()
	stop := make(chan struct{})
	var wg sync.WaitGroup
	var mu sync.Mutex
	var failed []string
	fail := func(format string, args ...any) {
		mu.Lock()
		failed = append(failed, fmt.Sprintf(format, args...))
		mu.Unlock()
	}
	// A block and its lift on another node, and a setting, in turn on the
	// nodes, a change about every 0.3 s.
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; ; i++ {
			select {
			case <-stop:
				return
			default:
			}
			set, lift := nodes[i%3], nodes[(i+1)%3]
			ip := fmt.Sprintf("198.51.100.%d", i%200+1)
			code, body := set.H.API("POST", "/blocks", map[string]any{"address": ip, "duration_s": 604800, "reason": "test"})
			if code != 200 {
				fail("block %s: %d %s", ip, code, body)
				return
			}
			var rb struct {
				Incident decisions.Incident `json:"incident"`
			}
			_ = json.Unmarshal([]byte(body), &rb)
			if err := apptest.DatabaseOf(nodes[(i+2)%3].H.Gateway).Put(ctx, "future_stream_v1", []byte(fmt.Sprintf(`{"n":%d}`, i))); err != nil {
				fail("setting: %v", err)
				return
			}
			time.Sleep(300 * time.Millisecond)
			// What an operator sees: the block in the list of the lifting
			// node's dashboard, where "Freigeben" is pressed.
			lift.H.WaitFor("the lifting node lists the block", func() bool {
				code, body := lift.H.API("GET", "/blocks", nil)
				return code == 200 && strings.Contains(string(body), rb.Incident.String())
			})
			if code, body := lift.H.API("POST", "/incidents/"+rb.Incident.String()+"/unblock", map[string]any{}); code != 200 {
				fail("unblock %s: %d %s", ip, code, body)
				return
			}
			time.Sleep(300 * time.Millisecond)
		}
	}()
	// Every node is asked once every 250 ms how it sees the others.
	views, differs, seen := 0, map[string]int{}, map[string]int{}
	end := time.Now().Add(20 * time.Second)
	for time.Now().Before(end) {
		for _, g := range nodes {
			for _, m := range group_of_gateways.ClusterOf(g.H.Gateway).Status().Members {
				if m.Name == g.Name {
					continue
				}
				views++
				for class, v := range m.SharedState {
					seen[v]++
					if v == "differs" {
						differs[class]++
					}
				}
			}
			if group_of_gateways.StateOf(g.H).StateDiffers() || slices.Contains(group_of_gateways.ClusterOf(g.H.Gateway).Reasons(), "cluster_state_differs") {
				differs["overview of "+g.Name]++
			}
		}
		time.Sleep(250 * time.Millisecond)
	}
	close(stop)
	wg.Wait()
	if len(failed) > 0 {
		t.Fatalf("the stream failed: %v", failed)
	}
	repairs := int64(0)
	for _, g := range nodes {
		repairs += group_of_gateways.StateOf(g.H).StateRepairs()
	}
	t.Logf("member views by class during the stream: %v", seen)
	// The nodes could be compared in between: the stream must not turn
	// every view into "unknown". How often a comparison finds equal points
	// depends on the speed of the machine (under the race detector in CI
	// "unknown" can outnumber "same"), so only that it happens is checked;
	// the lab measurement reports the shares on real VMs.
	if seen["same"] == 0 {
		t.Errorf("no view read same during the stream: %v", seen)
	}
	if len(differs) > 0 || repairs != 0 {
		t.Fatalf("under a stream of changes: %v of %d member views read a difference, %d repairs", differs, views, repairs)
	}
	// And when the stream ends every node reads the others as the same.
	for _, g := range nodes {
		g := g
		for _, o := range nodes {
			if o != g {
				o := o
				g.H.WaitFor(g.Name+" sees the same state on "+o.Name, func() bool { return allSame(sharedStateOf(g, o.Name)) })
			}
		}
	}
}

// A node that was not in step with its group for longer than a removed
// entry is remembered (30 days) takes the group's state as it is: an entry
// removed meanwhile, whose tombstone the group has dropped, does not come
// back through the copy the returning node held, neither on that node nor,
// by the repair of a difference, on the others.
func TestNodeAwayLongerThanATombstoneDoesNotBringARemovedEntryBack(t *testing.T) {
	t.Cleanup(clusterimpl.SetStateDiffTimes(time.Second, 2*time.Second, 2*time.Second))
	a, b := group_of_gateways.Pair(t)
	ctx := context.Background()
	const gone, kept = "198.51.100.41", "198.51.100.42"
	e := &store.AllowEntry{IP: gone, Label: "removed while web-2 is away", Level: allow.NoBlock, Expires: allow.Never, CreatedAt: time.Now(), Source: author.Dashboard}
	if err := apptest.DatabaseOf(b.H.Gateway).AddAllow(ctx, e); err != nil {
		t.Fatal(err)
	}
	if err := apptest.DatabaseOf(a.H.Gateway).AddAllow(ctx, &store.AllowEntry{IP: kept, Label: "stays", Level: allow.NoBlock, Expires: allow.Never, CreatedAt: time.Now(), Source: author.Dashboard}); err != nil {
		t.Fatal(err)
	}
	for _, g := range []*group_of_gateways.GroupNode{a, b} {
		g.H.WaitFor(g.Name+" allows both", func() bool { return allowed(g, gone) && allowed(g, kept) })
	}
	if err := b.H.Stop(); err != nil {
		t.Fatal(err)
	}
	if err := apptest.DatabaseOf(a.H.Gateway).DeleteAllow(ctx, e.ID); err != nil {
		t.Fatal(err)
	}
	a.H.WaitFor("web-1 published the removal", func() bool { return tombstones(t, a.ClusterDir(), "access") > 0 })
	// Thirty days later: the tombstone is gone on web-1 ...
	group_of_gateways.ExecCluster(t, a.ClusterDir(), `DELETE FROM records WHERE class = 'access' AND deleted = 1`)
	// ... and web-2 was last in step before that.
	group_of_gateways.ExecCluster(t, b.ClusterDir(), `UPDATE meta SET v = ? WHERE k = 'mark:in_step_at'`, fmt.Sprint(time.Now().Add(-31*24*time.Hour).UnixMilli()))
	b.Start(t)
	b.H.WaitFor("web-2 is in service", func() bool { return group_of_gateways.ClusterOf(b.H.Gateway).InService() })
	b.H.WaitFor("web-2 dropped the entry the group removed", func() bool { return !allowed(b, gone) && allowed(b, kept) })
	// Long enough for a difference to be repaired twice.
	time.Sleep(8 * time.Second)
	if allowed(a, gone) || allowed(b, gone) {
		t.Fatalf("the removed entry came back: web-1 %v, web-2 %v", allowed(a, gone), allowed(b, gone))
	}
	if !allowed(a, kept) || !allowed(b, kept) {
		t.Error("the entry the group holds was lost")
	}
}

func tombstones(t *testing.T, dir, class string) int {
	t.Helper()
	db, err := sql.Open("sqlite", "file:"+filepath.Join(dir, "cluster.db")+"?_pragma=busy_timeout(10000)")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var n int
	if err := db.QueryRow(`SELECT count(*) FROM records WHERE class = ? AND deleted = 1`, class).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

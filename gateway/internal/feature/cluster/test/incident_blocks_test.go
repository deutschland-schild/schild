//go:build !release

package test

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/netip"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	contract "github.com/deutschland-schild/schild/contract/cluster"
	"github.com/deutschland-schild/schild/contract/decisions"
	"github.com/deutschland-schild/schild/contract/netclass"
	"github.com/deutschland-schild/schild/gateway/internal/apptest"
	"github.com/deutschland-schild/schild/gateway/internal/apptest/group_of_gateways"
	"github.com/deutschland-schild/schild/gateway/internal/core"
	"github.com/deutschland-schild/schild/gateway/internal/feature/behaviour"
	clusterimpl "github.com/deutschland-schild/schild/gateway/internal/feature/cluster/impl"
	"github.com/deutschland-schild/schild/gateway/internal/feature/cluster/impl/mesh"
	"github.com/deutschland-schild/schild/gateway/internal/feature/dashboard/impl/stored_accounts"
	"github.com/deutschland-schild/schild/gateway/internal/feature/events/stored_events"
)

// The blocks of a group by incident (contracts/cluster.md section 5, ADR-0010): one record per block, a lift as a record of its own.

// recordIDs are the ids of the records of a class a node holds, sorted.
func recordIDs(t *testing.T, g *group_of_gateways.GroupNode, class string) []string {
	t.Helper()
	recs, err := group_of_gateways.NodeOf(g.H).State(class)
	if err != nil {
		t.Fatal(err)
	}
	out := []string{}
	for _, r := range recs {
		if !r.Deleted {
			out = append(out, r.ID)
		}
	}
	sort.Strings(out)
	return out
}

func holds(t *testing.T, g *group_of_gateways.GroupNode, class string, ids ...string) bool {
	t.Helper()
	sort.Strings(ids)
	return slices.Equal(recordIDs(t, g, class), ids)
}

// rawRecords reads the records of a node as they lie in its cluster.db.
func rawRecords(t *testing.T, g *group_of_gateways.GroupNode, where string, args ...any) []json.RawMessage {
	t.Helper()
	db, err := sql.Open("sqlite", "file:"+filepath.Join(g.ClusterDir(), "cluster.db")+"?_pragma=busy_timeout(10000)")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	rows, err := db.Query(`SELECT raw FROM records WHERE `+where, args...)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []json.RawMessage
	for rows.Next() {
		var raw []byte
		if err := rows.Scan(&raw); err != nil {
			t.Fatal(err)
		}
		out = append(out, raw)
	}
	return out
}

// carrying names the records in the cluster.db of a node whose id or data
// carries the text, as class and id.
func carrying(t *testing.T, g *group_of_gateways.GroupNode, text string) []string {
	t.Helper()
	var out []string
	for _, raw := range rawRecords(t, g, "1") {
		var rec contract.Record
		if err := json.Unmarshal(raw, &rec); err != nil {
			t.Fatal(err)
		}
		data, _ := rec.Payload()
		if strings.Contains(rec.ID, text) || strings.Contains(string(data), text) {
			out = append(out, rec.Class+" "+rec.ID)
		}
	}
	return out
}

// agentGroup is a group whose nodes serve the agent API.
func agentGroup(t *testing.T, names ...string) []*group_of_gateways.GroupNode {
	t.Helper()
	nodes := group_of_gateways.NewGroup(t, names...)
	for _, g := range nodes {
		g.MoreSettings = manyAgentCalls
		g.Start(t)
	}
	return nodes
}

// watchBlocked samples whether the client is blocked on each node, from now
// until stop: at every moment no change of a node's blocks is under way.
// stop reports the nodes that served the client for a moment.
func watchBlocked(t *testing.T, ip string, nodes ...*group_of_gateways.GroupNode) (stop func()) {
	t.Helper()
	addr := netip.MustParseAddr(ip)
	done := make(chan struct{})
	gaps := make([]atomic.Int64, len(nodes))
	var wg sync.WaitGroup
	for i, g := range nodes {
		wg.Add(1)
		go func(i int, x *core.Gateway) {
			defer wg.Done()
			for {
				select {
				case <-done:
					return
				default:
				}
				if apptest.BehaviourOf(x).GroupBlocked(addr).IsZero() {
					gaps[i].Add(1)
				}
				time.Sleep(200 * time.Microsecond)
			}
		}(i, g.H.Gateway)
	}
	return func() {
		t.Helper()
		close(done)
		wg.Wait()
		for i, g := range nodes {
			if n := gaps[i].Load(); n > 0 {
				t.Errorf("%s served the client in between (%d samples without a block), and one block of it ran the whole time", g.Name, n)
			}
		}
	}
}

// notReleased checks that no node released the address: the end of one
// block of a client is not a release of the client.
func notReleased(t *testing.T, ip string, since time.Time, nodes ...*group_of_gateways.GroupNode) {
	t.Helper()
	for _, g := range nodes {
		if apptest.BehaviourOf(g.H.Gateway).Engine.ReleasedSince(netip.MustParseAddr(ip), since) {
			t.Errorf("%s released the client, and one of its blocks was lifted", g.Name)
		}
	}
}

func blockUntil() time.Time { return time.Now().Add(15 * time.Minute).UTC().Truncate(time.Second) }

// writtenBlock is the data of a block record a test writes by hand.
func writtenBlock(ip, node string, until time.Time) *contract.IncidentBlock {
	return &contract.IncidentBlock{Client: ip, Bits: 32, Scope: contract.ScopeGateway, Source: decisions.Dashboard, Level: 1, Since: contract.TimeText(until.Add(-15 * time.Minute)),
		Until: contract.TimeText(until), DurationS: 900, NetClass: netclass.Hosting, Node: node}
}

// a: two nodes block one client at the same moment under two incidents.
// Every node holds both records; the lift of one incident (an agent names
// one) ends that block alone, the client stays blocked on every node; the
// lift of the second unblocks it everywhere. ("Freigeben" in the dashboard
// means the client and lifts both: TestFreigebenLiftsEveryBlockOfTheClient.)
func TestTwoBlocksOfOneClientStandSideBySide(t *testing.T) {
	apptest.Parallel(t)
	nodes := agentGroup(t, "web-1", "web-2", "web-3")
	for _, g := range nodes {
		g.H.Login()
	}
	group_of_gateways.InService(t, nodes...)
	const ip = "203.0.113.31"
	x, y := decisions.IncidentOfRecord("AAAA-AAA2"), decisions.IncidentOfRecord("BBBB-AAA3")
	nodes[0].Block(ip, x, 15*time.Minute)
	nodes[1].Block(ip, y, 15*time.Minute)
	for _, g := range nodes {
		g := g
		// A record lies in cluster.db before the node has applied it: the
		// lift of an agent asks what the node applied (BlockHeld).
		g.H.WaitFor(g.Name+" holds both blocks", func() bool {
			held := apptest.BehaviourOf(g.H.Gateway).BlockHeld
			return holds(t, g, contract.ClassIncidentBlocks, x.String(), y.String()) && !g.Blocked(ip).IsZero() && held(x) && held(y)
		})
	}
	if nodes[0].Blocked(ip) != x || nodes[1].Blocked(ip) != y {
		t.Fatalf("each node runs the block it decided: web-1 %q, web-2 %q", nodes[0].Blocked(ip), nodes[1].Blocked(ip))
	}
	start := time.Now()
	stop := watchBlocked(t, ip, nodes...)
	nodes[2].AgentLift(t, x, ip)
	for _, g := range nodes {
		g := g
		g.H.WaitFor(g.Name+" ended the released block and runs the other", func() bool {
			return holds(t, g, contract.ClassIncidentBlocks, y.String()) && holds(t, g, contract.ClassLifts, x.String()) && g.Blocked(ip) == y
		})
	}
	time.Sleep(time.Second)
	stop()
	notReleased(t, ip, start, nodes...)
	for _, g := range nodes {
		if got := g.Blocked(ip); got != y {
			t.Errorf("%s runs %q a second after one of two blocks was released, want %q", g.Name, got, y)
		}
	}
	nodes[0].Unblock(t, y, ip)
	for _, g := range nodes {
		g := g
		g.H.WaitFor(g.Name+" serves the client again", func() bool { return g.Blocked(ip).IsZero() && holds(t, g, contract.ClassIncidentBlocks) })
	}
}

// b: a block a full table drops on one node is no lift. Nothing is written,
// and the block stays on the others.
func TestBlockAFullTableDropsIsNoLift(t *testing.T) {
	apptest.Parallel(t)
	a, b := group_of_gateways.Pair(t)
	const ip = "203.0.113.32"
	x := decisions.IncidentOfRecord("CCCC-AAA2")
	a.Block(ip, x, 15*time.Minute)
	b.H.WaitFor("web-2 holds the block", func() bool { return b.Blocked(ip) == x })
	apptest.BehaviourOf(a.H.Gateway).Engine.EvictBlock(netip.MustParseAddr(ip))
	// web-1 holds the record of the block, so the block starts there again.
	a.H.WaitFor("web-1 runs the dropped block again", func() bool { return a.Blocked(ip) == x })
	time.Sleep(1500 * time.Millisecond)
	for _, g := range []*group_of_gateways.GroupNode{a, b} {
		if lifts := recordIDs(t, g, contract.ClassLifts); len(lifts) != 0 {
			t.Errorf("%s holds the lifts %v for a block a full table dropped", g.Name, lifts)
		}
		if !holds(t, g, contract.ClassIncidentBlocks, x.String()) {
			t.Errorf("%s lost the record of the block: %v", g.Name, recordIDs(t, g, contract.ClassIncidentBlocks))
		}
	}
	if got := b.Blocked(ip); got != x {
		t.Errorf("web-2 runs %q after web-1's table dropped the block, want %q", got, x)
	}
}

// c: dropped by a full table and blocked anew under another incident on
// that node: releasing the new incident ends the new block alone.
func TestBlockAfterADroppedOneIsABlockOfItsOwn(t *testing.T) {
	apptest.Parallel(t)
	nodes := agentGroup(t, "web-1", "web-2")
	a, b := nodes[0], nodes[1]
	group_of_gateways.InService(t, a, b)
	const ip = "203.0.113.33"
	x, y := decisions.IncidentOfRecord("DDDD-AAA2"), decisions.IncidentOfRecord("DDDD-AAA3")
	a.Block(ip, x, 15*time.Minute)
	b.H.WaitFor("web-2 holds the block", func() bool { return b.Blocked(ip) == x })
	a.BlockAnew(t, ip, y, 15*time.Minute)
	for _, g := range []*group_of_gateways.GroupNode{a, b} {
		g := g
		g.H.WaitFor(g.Name+" holds both blocks", func() bool {
			held := apptest.BehaviourOf(g.H.Gateway).BlockHeld
			return holds(t, g, contract.ClassIncidentBlocks, x.String(), y.String()) && held(x) && held(y)
		})
	}
	if a.Blocked(ip) != y || b.Blocked(ip) != x {
		t.Fatalf("web-1 runs %q (want %q), web-2 runs %q (want %q)", a.Blocked(ip), y, b.Blocked(ip), x)
	}
	start := time.Now()
	stop := watchBlocked(t, ip, a, b)
	defer notReleased(t, ip, start, a, b)
	defer stop()
	a.AgentLift(t, y, ip)
	for _, g := range []*group_of_gateways.GroupNode{a, b} {
		g := g
		g.H.WaitFor(g.Name+" ended the new block and runs the first", func() bool {
			return holds(t, g, contract.ClassIncidentBlocks, x.String()) && holds(t, g, contract.ClassLifts, y.String()) && g.Blocked(ip) == x
		})
	}
}

// d: a lift ends its block whichever of the two records arrives first. A
// block record handed to a node that holds the lift does not start the
// block and is not stored, also on a third node that never saw the block.
func TestLiftBeforeTheBlockRecordKeepsTheBlockFromStarting(t *testing.T) {
	apptest.Parallel(t)
	nodes := trio(t)
	a, b, c := nodes[0], nodes[1], nodes[2]
	for _, g := range nodes {
		g.H.Login()
	}
	group_of_gateways.InService(t, nodes...)
	blockRecord := func(incident decisions.Incident) json.RawMessage {
		raws := rawRecords(t, a, "class = ? AND id = ?", contract.ClassIncidentBlocks, incident)
		if len(raws) != 1 {
			t.Fatalf("web-1 holds %d records of the block %s", len(raws), incident)
		}
		return raws[0]
	}
	// The block first, then the lift; then the block record once more.
	const ip1 = "203.0.113.34"
	x1 := decisions.IncidentOfRecord("EEEE-AAA2")
	a.Block(ip1, x1, 15*time.Minute)
	for _, g := range nodes {
		g := g
		g.H.WaitFor(g.Name+" runs the block", func() bool { return g.Blocked(ip1) == x1 })
	}
	raw1 := blockRecord(x1)
	b.Unblock(t, x1, ip1)
	for _, g := range nodes {
		g := g
		g.H.WaitFor(g.Name+" ended the block", func() bool { return g.Blocked(ip1).IsZero() && holds(t, g, contract.ClassIncidentBlocks) })
	}
	for _, g := range nodes {
		if _, err := group_of_gateways.NodeOf(g.H).Take(raw1); err != nil {
			t.Fatal(err)
		}
	}
	// The lift first: web-3 was away for the block and its lift, takes the
	// lift when it returns and is handed the block record after it.
	const ip2 = "203.0.113.35"
	x2 := decisions.IncidentOfRecord("EEEE-AAA3")
	if err := c.H.Stop(); err != nil {
		t.Fatal(err)
	}
	a.Block(ip2, x2, 15*time.Minute)
	b.H.WaitFor("web-2 runs the second block", func() bool { return b.Blocked(ip2) == x2 })
	raw2 := blockRecord(x2)
	b.Unblock(t, x2, ip2)
	a.H.WaitFor("web-1 ended the second block", func() bool { return a.Blocked(ip2).IsZero() })
	c.Start(t)
	c.H.WaitFor("web-3 holds the lift", func() bool { return slices.Contains(recordIDs(t, c, contract.ClassLifts), x2.String()) })
	if got := c.Blocked(ip2); !got.IsZero() {
		t.Fatalf("web-3 runs %q before it was handed the block record", got)
	}
	if _, err := group_of_gateways.NodeOf(c.H).Take(raw2); err != nil {
		t.Fatal(err)
	}
	time.Sleep(time.Second)
	for _, g := range nodes {
		for _, ip := range []string{ip1, ip2} {
			if got := g.Blocked(ip); !got.IsZero() {
				t.Errorf("%s runs %q for %s: a block record that came after its lift started the block", g.Name, got, ip)
			}
		}
		if ids := recordIDs(t, g, contract.ClassIncidentBlocks); len(ids) != 0 {
			t.Errorf("%s stored the block records %v although it holds their lifts", g.Name, ids)
		}
	}
}

// e: a release on a node that does not run the block ends it on the others:
// a node in mode observe, and a node whose own allowlist names the address.
func TestReleaseOnANodeThatDoesNotRunTheBlock(t *testing.T) {
	apptest.Parallel(t)
	nodes := group_of_gateways.NewGroup(t, "web-1", "web-2", "web-3")
	a, b, c := nodes[0], nodes[1], nodes[2]
	c.Mode = "observe"
	for _, g := range nodes {
		g.Start(t)
	}
	for _, g := range nodes {
		g.H.Login()
	}
	group_of_gateways.InService(t, nodes...)
	const ip = "203.0.113.36"
	x := decisions.IncidentOfRecord("FFFF-AAA2")
	a.Block(ip, x, 15*time.Minute)
	b.H.WaitFor("web-2 runs the block", func() bool { return b.Blocked(ip) == x })
	// Held and applied: a release finds the blocks the node applied, and a
	// record is stored a moment before that.
	c.H.WaitFor("web-3 holds the block", func() bool {
		return holds(t, c, contract.ClassIncidentBlocks, x.String()) && apptest.BehaviourOf(c.H.Gateway).BlockHeld(x)
	})
	if got := c.Blocked(ip); !got.IsZero() {
		t.Fatalf("web-3 blocks %q in mode observe", got)
	}
	c.Release(t, ip)
	for _, g := range []*group_of_gateways.GroupNode{a, b} {
		g := g
		g.H.WaitFor(g.Name+" ended the block web-3 released", func() bool { return g.Blocked(ip).IsZero() })
	}
	// 192.0.2.10 is on the allowlist of the harness; the engine of web-1
	// holds a block of it all the same (set below the allowlist).
	const own = "192.0.2.10"
	y := decisions.IncidentOfRecord("FFFF-AAA3")
	a.Block(own, y, 15*time.Minute)
	b.H.WaitFor("web-2 holds the second block", func() bool {
		return holds(t, b, contract.ClassIncidentBlocks, y.String()) && apptest.BehaviourOf(b.H.Gateway).BlockHeld(y)
	})
	if got := b.Blocked(own); !got.IsZero() {
		t.Fatalf("web-2 blocks an address of its own allowlist: %q", got)
	}
	b.Release(t, own)
	a.H.WaitFor("web-1 ended the block web-2 released", func() bool { return a.Blocked(own).IsZero() })
}

// f: a lift whose write to the group fails is written in a later round, and
// it survives a restart of the node between the release and the write.
func TestLiftIsWrittenUntilItsWriteSucceeds(t *testing.T) {
	a, b := group_of_gateways.Pair(t)
	b.H.Login()
	var fail atomic.Bool
	failing := b.H.Gateway
	defer apptest.SetTestLiftWrite(func(x *core.Gateway, _ decisions.Incident) error {
		if x == failing && fail.Load() {
			return errors.New("test: the store of the group does not take the write")
		}
		return nil
	})()
	const ip1 = "203.0.113.37"
	x1 := decisions.IncidentOfRecord("GGGG-AAA2")
	fail.Store(true)
	a.Block(ip1, x1, 15*time.Minute)
	b.H.WaitFor("web-2 runs the block", func() bool { return b.Blocked(ip1) == x1 })
	b.Release(t, ip1)
	time.Sleep(1200 * time.Millisecond)
	if a.Blocked(ip1) != x1 || !b.Blocked(ip1).IsZero() {
		t.Fatalf("while the write fails: web-1 %q (want the block), web-2 %q (want none)", a.Blocked(ip1), b.Blocked(ip1))
	}
	fail.Store(false)
	a.H.WaitFor("web-1 ended the block when the write went through", func() bool { return a.Blocked(ip1).IsZero() })

	// The same with a restart of web-2 before the write went through.
	const ip2 = "203.0.113.38"
	x2 := decisions.IncidentOfRecord("GGGG-AAA3")
	fail.Store(true)
	a.Block(ip2, x2, 15*time.Minute)
	b.H.WaitFor("web-2 runs the second block", func() bool { return b.Blocked(ip2) == x2 })
	b.Release(t, ip2)
	time.Sleep(600 * time.Millisecond)
	if a.Blocked(ip2) != x2 {
		t.Fatalf("web-1 runs %q before the lift was written", a.Blocked(ip2))
	}
	if err := b.H.Stop(); err != nil {
		t.Fatal(err)
	}
	b.Start(t) // a new gateway: the hook holds the old one and fails no write of it
	a.H.WaitFor("web-1 ended the block after the restart of web-2", func() bool { return a.Blocked(ip2).IsZero() })
	if got := b.Blocked(ip2); !got.IsZero() {
		t.Errorf("web-2 runs %q after its restart, and the address was released there", got)
	}
	b.H.WaitFor("web-2 holds the lift it wrote", func() bool { return slices.Contains(recordIDs(t, b, contract.ClassLifts), x2.String()) })
}

// g: a lift that arrives late does not end a newer block of the same
// client: it names its incident, and the newer block has another.
func TestLateLiftLeavesANewerBlockOfTheClientAlone(t *testing.T) {
	a, b := group_of_gateways.Pair(t)
	b.H.Login()
	var fail atomic.Bool
	failing := b.H.Gateway
	defer apptest.SetTestLiftWrite(func(x *core.Gateway, _ decisions.Incident) error {
		if x == failing && fail.Load() {
			return errors.New("test: web-2 is cut off")
		}
		return nil
	})()
	const ip = "203.0.113.39"
	x, y := decisions.IncidentOfRecord("HHHH-AAA2"), decisions.IncidentOfRecord("HHHH-AAA3")
	a.Block(ip, x, 15*time.Minute)
	b.H.WaitFor("web-2 runs the block", func() bool { return b.Blocked(ip) == x })
	fail.Store(true)
	b.Release(t, ip)
	// Meanwhile the block ends on web-1 without a lift, and the client is
	// blocked anew there.
	a.BlockAnew(t, ip, y, 15*time.Minute)
	b.H.WaitFor("web-2 runs the newer block", func() bool { return b.Blocked(ip) == y })
	fail.Store(false)
	for _, g := range []*group_of_gateways.GroupNode{a, b} {
		g := g
		g.H.WaitFor(g.Name+" holds the late lift and the newer block", func() bool {
			return holds(t, g, contract.ClassLifts, x.String()) && holds(t, g, contract.ClassIncidentBlocks, y.String())
		})
	}
	time.Sleep(time.Second)
	for _, g := range []*group_of_gateways.GroupNode{a, b} {
		if got := g.Blocked(ip); got != y {
			t.Errorf("%s runs %q after the late lift of %s, want the newer block %s", g.Name, got, x, y)
		}
	}
}

// h: a node that was away while an address was erased returns with its
// block from before the erasure. The block does not start on the others and
// ends on the node that returns. A block set later than the bound of
// clocks after the erasure is a new decision and stands.
func TestErasureEndsTheBlockANodeBringsBack(t *testing.T) {
	apptest.Parallel(t)
	a, b := group_of_gateways.Pair(t)
	ctx := context.Background()
	a.H.Login()
	b.H.WaitFor("web-2 knows the user", func() bool { return stored_accounts.NewStoredAccounts(apptest.DatabaseOf(b.H.Gateway)).HasUsers(ctx) })
	const ip = "203.0.113.40"
	x, y := decisions.IncidentOfRecord("JJJJ-AAA2"), decisions.IncidentOfRecord("JJJJ-AAA3")
	if err := b.H.Stop(); err != nil {
		t.Fatal(err)
	}
	a.Block(ip, x, 15*time.Minute)
	a.H.WaitFor("web-1 wrote the record of its block", func() bool { return holds(t, a, contract.ClassIncidentBlocks, x.String()) })
	if err := a.H.Stop(); err != nil {
		t.Fatal(err)
	}
	b.Start(t)
	b.H.Login()
	if code, body := b.H.API("POST", "/privacy/delete", map[string]any{"ip": ip, "confirm": true}); code != 200 {
		t.Fatalf("erasure on web-2: %d %s", code, body)
	}
	a.Start(t)
	a.H.WaitFor("web-1 ended its block from before the erasure", func() bool { return a.Blocked(ip).IsZero() && holds(t, a, contract.ClassIncidentBlocks) })
	time.Sleep(1500 * time.Millisecond)
	for _, g := range []*group_of_gateways.GroupNode{a, b} {
		if got := g.Blocked(ip); !got.IsZero() {
			t.Errorf("%s runs %q: the block from before the erasure came back", g.Name, got)
		}
		if ids := recordIDs(t, g, contract.ClassIncidentBlocks); len(ids) != 0 {
			t.Errorf("%s holds the block records %v of an erased client", g.Name, ids)
		}
	}
	// A block decided within the bound of clocks after the erasure runs on
	// no node, the node that decided it included: the erasure wins.
	z := decisions.IncidentOfRecord("JJJJ-AAA4")
	a.Block(ip, z, 15*time.Minute)
	a.H.WaitFor("web-1 ended the block it decided right after the erasure", func() bool { return a.Blocked(ip).IsZero() })
	time.Sleep(600 * time.Millisecond)
	for _, g := range []*group_of_gateways.GroupNode{a, b} {
		if got, ids := g.Blocked(ip), recordIDs(t, g, contract.ClassIncidentBlocks); !got.IsZero() || len(ids) != 0 {
			t.Errorf("%s runs %q and holds %v for a block from the minute after the erasure", g.Name, got, ids)
		}
	}
	// Later than the bound of clocks after the erasure.
	apptest.BehaviourOf(a.H.Gateway).Engine.SetAgentBlock(behaviour.NewBlock{Client: netip.MustParseAddr(ip), By: decisions.Dashboard, NetClass: netclass.Hosting, Duration: 15 * time.Minute, Time: time.Now().Add(contract.MaxClockAhead + 2*time.Second)}, y)
	b.H.WaitFor("web-2 runs the block set after the erasure", func() bool { return b.Blocked(ip) == y })
	time.Sleep(time.Second)
	for _, g := range []*group_of_gateways.GroupNode{a, b} {
		if got := g.Blocked(ip); got != y || !holds(t, g, contract.ClassIncidentBlocks, y.String()) {
			t.Errorf("%s runs %q and holds %v: a block set after the erasure does not stand", g.Name, got, recordIDs(t, g, contract.ClassIncidentBlocks))
		}
	}
}

// i: after a lift no record in the cluster.db of any node carries the
// address of the client, and the lift names none.
func TestLiftedBlockLeavesNoAddressInTheStore(t *testing.T) {
	apptest.Parallel(t)
	nodes := trio(t)
	nodes[1].H.Login()
	const ip = "203.0.113.41"
	x := decisions.IncidentOfRecord("KKKK-AAA2")
	nodes[0].Block(ip, x, 15*time.Minute)
	for _, g := range nodes {
		g := g
		g.H.WaitFor(g.Name+" runs the block and holds its record, with the address", func() bool { return g.Blocked(ip) == x && len(carrying(t, g, ip)) > 0 })
	}
	nodes[1].Release(t, ip)
	for _, g := range nodes {
		g := g
		g.H.WaitFor(g.Name+" holds the lift and no record with the address", func() bool {
			return holds(t, g, contract.ClassLifts, x.String()) && len(carrying(t, g, ip)) == 0
		})
		for _, raw := range rawRecords(t, g, "class = ?", contract.ClassLifts) {
			var rec contract.Record
			if err := json.Unmarshal(raw, &rec); err != nil {
				t.Fatal(err)
			}
			if data, _ := rec.Payload(); string(data) != `{"node":"web-2"}` {
				t.Errorf("%s: the lift carries %s, want the name of the node alone", g.Name, data)
			}
		}
	}
}

// j: a block record whose clock is later than the lift of its incident (a
// node up to 60 s ahead) does not bring the block back.
func TestBlockRecordWithALaterClockDoesNotBeatItsLift(t *testing.T) {
	apptest.Parallel(t)
	a, b := group_of_gateways.Pair(t)
	ctx := context.Background()
	const ip = "203.0.113.42"
	x := decisions.IncidentOfRecord("LLLL-AAA2")
	if err := stored_events.LiftIncidents(ctx, apptest.DatabaseOf(a.H.Gateway), time.Now(), x); err != nil {
		t.Fatal(err)
	}
	b.H.WaitFor("web-2 holds the lift", func() bool { return holds(t, b, contract.ClassLifts, x.String()) })
	lifts, err := group_of_gateways.NodeOf(b.H).State(contract.ClassLifts)
	if err != nil || len(lifts) != 1 {
		t.Fatal(err, len(lifts))
	}
	if err := b.H.Stop(); err != nil {
		t.Fatal(err)
	}
	// web-2 writes the block of that incident with a clock 50 s ahead.
	ahead := func() time.Time { return time.Now().Add(50 * time.Second) }
	b.WriteStopped(t, ahead, func(n *mesh.Node) {
		until := blockUntil()
		rec, err := n.Publish(contract.ClassIncidentBlocks, x.String(), writtenBlock(ip, "web-2", until), false, until)
		if err != nil {
			t.Fatal(err)
		}
		if rec.HLC <= lifts[0].HLC {
			t.Fatalf("the block record is not later than the lift: %d, %d", rec.HLC, lifts[0].HLC)
		}
	})
	b.Start(t)
	group_of_gateways.InService(t, a, b)
	time.Sleep(2 * time.Second)
	for _, g := range []*group_of_gateways.GroupNode{a, b} {
		if got := g.Blocked(ip); !got.IsZero() {
			t.Errorf("%s runs %q: a block record with a later clock beat the lift of its incident", g.Name, got)
		}
		if ids := recordIDs(t, g, contract.ClassIncidentBlocks); len(ids) != 0 {
			t.Errorf("%s stored the block records %v although it holds the lift", g.Name, ids)
		}
	}
}

// l: no echo. In a group of three one release leaves one record of class
// lifts, written by the node the person released on; a block that ends at
// its time leaves none.
func TestOneReleaseIsOneLiftOfOneNode(t *testing.T) {
	apptest.Parallel(t)
	nodes := trio(t)
	nodes[1].H.Login()
	group_of_gateways.InService(t, nodes...)
	const ip = "203.0.113.46"
	x := decisions.IncidentOfRecord("NNNN-AAA2")
	nodes[0].Block(ip, x, 15*time.Minute)
	for _, g := range nodes {
		g := g
		g.H.WaitFor(g.Name+" runs the block", func() bool { return g.Blocked(ip) == x })
	}
	nodes[1].Release(t, ip)
	for _, g := range nodes {
		g := g
		g.H.WaitFor(g.Name+" ended the block", func() bool { return g.Blocked(ip).IsZero() && holds(t, g, contract.ClassLifts, x.String()) })
	}
	// A block that ends at its time. Ten seconds: the block has to reach
	// web-3 while it runs, its record ends at the whole second before, and a
	// busy machine under the race detector needs seconds for the way. With
	// three seconds the block was over before web-3 held it, and no wait
	// brings it back.
	const short = "203.0.113.47"
	y := decisions.IncidentOfRecord("NNNN-AAA3")
	nodes[0].Block(short, y, 10*time.Second)
	nodes[2].H.WaitFor("web-3 runs the short block", func() bool { return nodes[2].Blocked(short) == y })
	nodes[2].H.WaitFor("the short block is over", func() bool { return nodes[2].Blocked(short).IsZero() && nodes[0].Blocked(short).IsZero() })
	time.Sleep(2 * time.Second)
	for _, g := range nodes {
		lifts, err := group_of_gateways.NodeOf(g.H).State(contract.ClassLifts)
		if err != nil {
			t.Fatal(err)
		}
		if len(lifts) != 1 || lifts[0].ID != x.String() || lifts[0].Origin != group_of_gateways.NodeOf(nodes[1].H).ID() {
			t.Errorf("%s holds %d lifts, want the one of %s written by web-2", g.Name, len(lifts), x)
			for _, l := range lifts {
				t.Logf("%s: lift of %s by %s", g.Name, l.ID, group_of_gateways.NodeOf(g.H).PeerName(l.Origin))
			}
		}
	}
	// Nobody but web-2 signed a lift: the sequence numbers of the others
	// name no record of class lifts either.
	for _, g := range nodes {
		for _, raw := range rawRecords(t, g, "class = ?", contract.ClassLifts) {
			var rec contract.Record
			if json.Unmarshal(raw, &rec) != nil || rec.Origin != group_of_gateways.NodeOf(nodes[1].H).ID() {
				t.Errorf("%s holds a lift signed by another node than web-2", g.Name)
			}
		}
	}
}

// m: lifts leave while the bound of running blocks holds new blocks back.
func TestBoundOfBlocksDoesNotHoldALiftBack(t *testing.T) {
	apptest.Parallel(t)
	a, b := group_of_gateways.Pair(t)
	ctx := context.Background()
	group_of_gateways.InService(t, a, b)
	apptest.BehaviourOf(a.H.Gateway).SetGroupBlocksMax(2)
	a.Block("203.0.113.48", decisions.IncidentOfRecord("PPPP-AAA2"), 15*time.Minute)
	a.Block("203.0.113.49", decisions.IncidentOfRecord("PPPP-AAA3"), 15*time.Minute)
	b.H.WaitFor("web-2 runs the two blocks within the bound", func() bool { return !b.Blocked("203.0.113.48").IsZero() && !b.Blocked("203.0.113.49").IsZero() })
	a.Block("203.0.113.50", decisions.IncidentOfRecord("PPPP-AAA4"), 15*time.Minute)
	time.Sleep(time.Second)
	if got := b.Blocked("203.0.113.50"); !got.IsZero() {
		t.Fatalf("web-2 runs %q: the bound did not hold the third block back", got)
	}
	// A lift of an incident the node holds no block of: the bound stays
	// reached while it leaves.
	if err := stored_events.LiftIncidents(ctx, apptest.DatabaseOf(a.H.Gateway), time.Now(), decisions.IncidentOfRecord("PPPP-9999")); err != nil {
		t.Fatal(err)
	}
	b.H.WaitFor("web-2 took the lift", func() bool { return holds(t, b, contract.ClassLifts, "PPPP-9999") })
	if got := b.Blocked("203.0.113.50"); !got.IsZero() {
		t.Errorf("web-2 runs %q: the bound was not reached while the lift left", got)
	}
}

// n: the hash of the blocks is the same on every node after blocks and
// lifts settled, and it covers what the contract says: the blocks the node
// holds a record of that are not lifted.
func TestHashOfBlocksIsTheSameOnEveryNode(t *testing.T) {
	t.Cleanup(clusterimpl.SetStateDiffTimes(2*time.Second, 5*time.Second, 5*time.Second))
	nodes := trio(t)
	a, b, c := nodes[0], nodes[1], nodes[2]
	b.H.Login()
	group_of_gateways.InService(t, nodes...)
	const ip, ip2 = "203.0.113.52", "203.0.113.53"
	x, y, z := decisions.IncidentOfRecord("QQQQ-AAA3"), decisions.IncidentOfRecord("QQQQ-AAA4"), decisions.IncidentOfRecord("QQQQ-AAA5")
	a.Block(ip, x, 15*time.Minute)
	b.Block(ip, y, 15*time.Minute)
	c.Block(ip2, z, 15*time.Minute)
	for _, g := range nodes {
		g := g
		g.H.WaitFor(g.Name+" holds every block", func() bool {
			held := apptest.BehaviourOf(g.H.Gateway).BlockHeld
			return holds(t, g, contract.ClassIncidentBlocks, x.String(), y.String(), z.String()) && held(x) && held(y) && held(z)
		})
		if got, want := group_of_gateways.StateOf(g.H).HashedBlocks(), []decisions.Incident{x, y, z}; !slices.Equal(got, want) {
			t.Errorf("%s hashes the blocks %v, want %v: every block held", g.Name, got, want)
		}
	}
	b.Release(t, ip2)
	// The lift of one incident of a client that has two blocks.
	if err := stored_events.LiftIncidents(context.Background(), apptest.DatabaseOf(c.H.Gateway), time.Now(), x); err != nil {
		t.Fatal(err)
	}
	for _, g := range nodes {
		g := g
		g.H.WaitFor(g.Name+" holds the block that is left", func() bool {
			return holds(t, g, contract.ClassIncidentBlocks, y.String()) && holds(t, g, contract.ClassLifts, x.String(), z.String())
		})
		if got, want := group_of_gateways.StateOf(g.H).HashedBlocks(), []decisions.Incident{y}; !slices.Equal(got, want) {
			t.Errorf("%s hashes the blocks %v after the lifts, want %v: no lifted block", g.Name, got, want)
		}
	}
	for _, g := range nodes {
		for _, other := range nodes {
			if g == other {
				continue
			}
			g, other := g, other
			g.H.WaitFor(g.Name+" sees the same blocks on "+other.Name, func() bool { return sharedStateOf(g, other.Name)["blocks"] == "same" })
		}
		if n := group_of_gateways.ClusterOf(g.H.Gateway).Status().Shared.Blocks; n != 1 {
			t.Errorf("%s shows %d shared blocks, want the one that is not lifted", g.Name, n)
		}
	}
	time.Sleep(8 * time.Second)
	for _, g := range nodes {
		if group_of_gateways.StateOf(g.H).StateDiffers() || slices.Contains(group_of_gateways.ClusterOf(g.H.Gateway).Reasons(), "cluster_state_differs") {
			t.Errorf("%s names a difference although the blocks settled", g.Name)
		}
	}
}

// o: a node draws no incident number it holds a block record or a lift of.
// An incident of its own that has neither is no block of the group, and the
// number is drawn from memory alone: the request path asks.
func TestKnownIncidentNumberIsNotDrawnAgain(t *testing.T) {
	// Not parallel: the test asks what web-2 knows right after the records
	// arrived, and web-2 had not noted them yet when other tests took the CPU
	// (2 of 7 runs under the race detector).
	a, b := group_of_gateways.Pair(t)
	ctx := context.Background()
	b.H.Login()
	const ip = "203.0.113.54"
	block, lift, fresh := decisions.IncidentOfRecord("RRRR-AAA2"), decisions.IncidentOfRecord("RRRR-AAA3"), decisions.IncidentOfRecord("RRRR-AAA5")
	a.Block("192.0.2.10", block, 15*time.Minute) // on the allowlist of web-2: a record, no block and no incident there
	if err := stored_events.LiftIncidents(ctx, apptest.DatabaseOf(a.H.Gateway), time.Now(), lift); err != nil {
		t.Fatal(err)
	}
	// The node notes a number when the handler of the record ran, a moment
	// after the record is in its store: wait for the note, not for the row.
	b.H.WaitFor("web-2 holds the block record and the lift and knows both numbers", func() bool {
		return holds(t, b, contract.ClassIncidentBlocks, block.String()) && holds(t, b, contract.ClassLifts, lift.String()) &&
			apptest.BehaviourOf(b.H.Gateway).IncidentKnown(block) && apptest.BehaviourOf(b.H.Gateway).IncidentKnown(lift)
	})
	if apptest.BehaviourOf(b.H.Gateway).IncidentKnown(fresh) {
		t.Fatalf("web-2 knows the number %s, which nobody used", fresh)
	}
	draws := []string{block.String(), lift.String(), fresh.String()}
	var drawn atomic.Int32
	apptest.BehaviourOf(b.H.Gateway).Engine.DrawIncidents(func() decisions.Incident {
		return decisions.IncidentOfRecord(draws[min(int(drawn.Add(1))-1, len(draws)-1)])
	})
	code, body := b.H.API("POST", "/blocks", map[string]any{"address": ip, "duration_s": 3600, "reason": "test"})
	if code != 200 {
		t.Fatalf("block on web-2: %d %s", code, body)
	}
	var rb struct {
		Incident decisions.Incident `json:"incident"`
	}
	_ = json.Unmarshal(body, &rb)
	if rb.Incident != fresh {
		t.Errorf("the new block has the number %s, want %s: the two numbers before it are known", rb.Incident, fresh)
	}
}

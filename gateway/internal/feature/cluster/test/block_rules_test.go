//go:build !release

package test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http/httptest"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	contractapi "github.com/deutschland-schild/schild/contract/agentapi"
	"github.com/deutschland-schild/schild/contract/allow"
	"github.com/deutschland-schild/schild/contract/author"
	contract "github.com/deutschland-schild/schild/contract/cluster"
	"github.com/deutschland-schild/schild/contract/decisions"
	"github.com/deutschland-schild/schild/contract/events"
	"github.com/deutschland-schild/schild/contract/netclass"
	"github.com/deutschland-schild/schild/gateway/internal/apptest"
	"github.com/deutschland-schild/schild/gateway/internal/apptest/group_of_gateways"
	"github.com/deutschland-schild/schild/gateway/internal/core"
	allowlist "github.com/deutschland-schild/schild/gateway/internal/feature/allowlist/impl"
	"github.com/deutschland-schild/schild/gateway/internal/feature/behaviour"
	"github.com/deutschland-schild/schild/gateway/internal/feature/behaviour/impl/stored_blocks"
	"github.com/deutschland-schild/schild/gateway/internal/feature/cluster/impl/mesh"
	"github.com/deutschland-schild/schild/gateway/internal/feature/dashboard/impl/stored_accounts"
	"github.com/deutschland-schild/schild/gateway/internal/feature/events/stored_events"
	"github.com/deutschland-schild/schild/gateway/internal/feature/storage"
	"github.com/deutschland-schild/schild/gateway/internal/feature/storage/store"
)

// The rules of the blocks of a group that a review of the first build of
// ADR-0010 found broken: a client the node holds a block of is blocked on it, a
// node writes only what it decided, and no release goes without its lift.

// A block the node holds and does not run starts when the block that ran
// ends at its time, also when it is the only one left of its client.
func TestHeldBlockStartsWhenTheOneThatRanEndsAtItsTime(t *testing.T) {
	apptest.Parallel(t)
	a, b := group_of_gateways.Pair(t)
	group_of_gateways.InService(t, a, b)
	const ip = "203.0.113.60"
	x, y := decisions.IncidentOfRecord("SSSS-AAA2"), decisions.IncidentOfRecord("SSSS-AAA3")
	b.Block(ip, y, 15*time.Minute)
	a.H.WaitFor("web-1 runs the block of web-2", func() bool { return a.Blocked(ip) == y })
	// web-1 decides a short block of its own for the client, in place of
	// the one it ran: no step of the test has to fit into its three seconds.
	a.BlockAnew(t, ip, x, 3*time.Second)
	if !slices.Contains(recordIDs(t, a, contract.ClassIncidentBlocks), y.String()) {
		t.Fatalf("web-1 holds %v, want the block of web-2", recordIDs(t, a, contract.ClassIncidentBlocks))
	}
	a.H.WaitFor("web-1 runs the block of web-2 after its own ended", func() bool { return a.Blocked(ip) == y })
	if got := b.Blocked(ip); got != y {
		t.Errorf("web-2 runs %q, want %q", got, y)
	}
}

// A lift ends a block the node held no record of (its own, not written
// yet): the block the group holds of that client starts at once.
func TestHeldBlockStartsWhenALiftEndsABlockWithoutARecord(t *testing.T) {
	apptest.Parallel(t)
	a, b := group_of_gateways.Pair(t)
	ctx := context.Background()
	group_of_gateways.InService(t, a, b)
	const ip = "203.0.113.61"
	x, y := decisions.IncidentOfRecord("SSSS-AAA4"), decisions.IncidentOfRecord("SSSS-AAA5")
	apptest.BehaviourOf(a.H.Gateway).SetGroupBlocksMax(0) // web-1 writes no block
	a.Block(ip, x, 15*time.Minute)
	b.Block(ip, y, 15*time.Minute)
	a.H.WaitFor("web-1 holds the block of web-2 and runs its own", func() bool { return holds(t, a, contract.ClassIncidentBlocks, y.String()) && a.Blocked(ip) == x })
	stop := watchBlocked(t, ip, a)
	if err := stored_events.LiftIncidents(ctx, apptest.DatabaseOf(b.H.Gateway), time.Now(), x); err != nil {
		t.Fatal(err)
	}
	a.H.WaitFor("web-1 took the lift and runs the block of web-2", func() bool { return holds(t, a, contract.ClassLifts, x.String()) && a.Blocked(ip) == y })
	stop()
}

// An erasure ends the blocks from before it; a block the group holds that
// was set later starts at once on a node that ran one from before.
func TestHeldBlockStartsWhenAnErasureEndsTheOneThatRan(t *testing.T) {
	apptest.Parallel(t)
	a, b := group_of_gateways.Pair(t)
	group_of_gateways.InService(t, a, b)
	const ip = "203.0.113.62"
	x, y := decisions.IncidentOfRecord("SSSS-AAA6"), decisions.IncidentOfRecord("SSSS-AAA7")
	apptest.BehaviourOf(b.H.Gateway).SetGroupBlocksMax(0) // the block of web-2 stays its own
	b.Block(ip, x, 15*time.Minute)
	// Set three minutes after the erasure to come.
	apptest.BehaviourOf(a.H.Gateway).Engine.SetAgentBlock(behaviour.NewBlock{Client: netip.MustParseAddr(ip), By: decisions.Dashboard, NetClass: netclass.Hosting, Duration: 15 * time.Minute, Time: time.Now().Add(3 * time.Minute)}, y)
	b.H.WaitFor("web-2 holds the later block and runs its own", func() bool { return holds(t, b, contract.ClassIncidentBlocks, y.String()) && b.Blocked(ip) == x })
	stop := watchBlocked(t, ip, b)
	// The erasure, as a record of web-1: no dashboard, so no lift.
	if err := a.H.Stop(); err != nil {
		t.Fatal(err)
	}
	a.WriteStopped(t, nil, func(n *mesh.Node) {
		if _, err := n.Publish(contract.ClassErasure, ip, &contract.Erasure{IP: ip, Node: "web-1"}, false, time.Now().Add(contract.ErasureKeepS*time.Second)); err != nil {
			t.Fatal(err)
		}
	})
	a.Start(t)
	b.H.WaitFor("web-2 took the erasure and runs the later block", func() bool { return holds(t, b, contract.ClassErasure, ip) && b.Blocked(ip) == y })
	stop()
	if lifts := recordIDs(t, b, contract.ClassLifts); len(lifts) != 0 {
		t.Errorf("web-2 holds the lifts %v after an erasure it only took", lifts)
	}
}

// A block the node holds and does not run because its allowlist names the
// address starts when the entry is gone, on the node that decided it and
// on the node that took it.
func TestHeldBlockStartsWhenTheAllowlistEntryEnds(t *testing.T) {
	apptest.Parallel(t)
	a, b := group_of_gateways.Pair(t)
	ctx := context.Background()
	group_of_gateways.InService(t, a, b)
	const ip = "203.0.113.63"
	x := decisions.IncidentOfRecord("SSSS-AAA8")
	a.Block(ip, x, 15*time.Minute)
	b.H.WaitFor("web-2 runs the block", func() bool { return b.Blocked(ip) == x })
	entry := &store.AllowEntry{IP: ip, Label: "for a while", Level: allow.NoBlock, Expires: allow.Never, CreatedAt: time.Now(), Source: author.Dashboard}
	if err := apptest.DatabaseOf(b.H.Gateway).AddAllow(ctx, entry); err != nil {
		t.Fatal(err)
	}
	for _, g := range []*group_of_gateways.GroupNode{a, b} {
		g := g
		g.H.WaitFor(g.Name+" allows the address and ended the block", func() bool { return allowed(g, ip) && g.Blocked(ip).IsZero() })
		if !holds(t, g, contract.ClassIncidentBlocks, x.String()) {
			t.Fatalf("%s lost the record of the block: an allowlist entry is no lift", g.Name)
		}
	}
	time.Sleep(1500 * time.Millisecond) // the group looks for blocks to start
	for _, g := range []*group_of_gateways.GroupNode{a, b} {
		if !g.Blocked(ip).IsZero() {
			t.Errorf("%s started the block of an address on its allowlist", g.Name)
		}
	}
	if err := apptest.DatabaseOf(b.H.Gateway).DeleteAllow(ctx, entry.ID); err != nil {
		t.Fatal(err)
	}
	for _, g := range []*group_of_gateways.GroupNode{a, b} {
		g := g
		g.H.WaitFor(g.Name+" runs the block again without the entry", func() bool { return !allowed(g, ip) && g.Blocked(ip) == x })
		if lifts := recordIDs(t, g, contract.ClassLifts); len(lifts) != 0 {
			t.Errorf("%s holds the lifts %v, and nobody released", g.Name, lifts)
		}
	}
}

// I1: a node writes only the blocks it decided. A block it took from the
// group and keeps over a restart is none, also when the node lost its
// cluster directory and holds no record of it: the record of the node that
// decided stays. A block the node decided itself is written again.
func TestNodeWritesOnlyTheBlocksItDecided(t *testing.T) {
	apptest.Parallel(t)
	a, b := group_of_gateways.Pair(t)
	ctx := context.Background()
	group_of_gateways.InService(t, a, b)
	// Kept blocks: over 24 h, of an address the geo fixture knows as hosting.
	const ip, own = "203.0.113.57", "203.0.113.58"
	x, y := decisions.IncidentOfRecord("TTTT-AAA2"), decisions.IncidentOfRecord("TTTT-AAA3")
	a.Block(ip, x, 48*time.Hour)
	b.Block(own, y, 48*time.Hour)
	for _, g := range []*group_of_gateways.GroupNode{a, b} {
		g := g
		g.H.WaitFor(g.Name+" runs both blocks and keeps their rows", func() bool {
			return g.Blocked(ip) == x && g.Blocked(own) == y && keeps(t, g, ip, own)
		})
	}
	signer := func(g *group_of_gateways.GroupNode, incident decisions.Incident) string {
		recs, err := group_of_gateways.NodeOf(g.H).State(contract.ClassIncidentBlocks)
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range recs {
			if blk, err := contract.DecodeIncidentBlock(r); err == nil && r.ID == incident.String() {
				return r.Origin + " " + blk.Node
			}
		}
		return ""
	}
	want := group_of_gateways.NodeOf(a.H).ID() + " web-1"
	if got := signer(b, x); got != want {
		t.Fatalf("the record of the block is signed %q, want %q", got, want)
	}
	apptest.BehaviourOf(b.H.Gateway).FlushBlocks()
	if taken, err := stored_blocks.NewStoredBlocks(apptest.DatabaseOf(b.H.Gateway)).Taken(ctx); err != nil || !slices.Equal(taken, []string{ip}) {
		t.Fatalf("web-2 keeps %v as taken from the group (%v), want the block of web-1 alone", taken, err)
	}
	// web-2 loses its cluster directory and starts as a new member.
	if err := b.H.Stop(); err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(b.ClusterDir()); err != nil {
		t.Fatal(err)
	}
	b.Start(t)
	// Its first round ran before its mesh: the block it decided runs, and
	// the block of web-1 waits for its record, which web-2 does not hold.
	if b.Blocked(own) != y {
		t.Fatalf("after its restart web-2 runs %q for the block it decided and kept", b.Blocked(own))
	}
	group_of_gateways.InService(t, a, b)
	b.H.WaitFor("web-2 runs the block of web-1 again, from its record", func() bool { return b.Blocked(ip) == x })
	// Its own block is written again, under its new key.
	wantOwn := group_of_gateways.NodeOf(b.H).ID() + " web-2"
	a.H.WaitFor("web-1 holds the block web-2 decided, written again by web-2", func() bool { return signer(a, y) == wantOwn })
	time.Sleep(1500 * time.Millisecond)
	for _, g := range []*group_of_gateways.GroupNode{a, b} {
		if got := signer(g, x); got != want {
			t.Errorf("%s holds the block of web-1 signed %q, want %q: web-2 wrote a block it did not decide", g.Name, got, want)
		}
		if g.Blocked(ip) != x {
			t.Errorf("%s runs %q for the block of web-1", g.Name, g.Blocked(ip))
		}
	}
}

// I2: the release of an address is one step with the blocks it lifts. A
// block record that arrives while the release is under way either came
// before it, and is lifted with it, or after it: then the block is one of
// before the release, and the node lifts it when it takes the record
// (contracts/cluster.md, lifts: a release covers the blocks of before).
// Never ended on this node alone, without a lift for the group.
func TestReleaseIsOneStepWithTheBlocksItLifts(t *testing.T) {
	a, b := group_of_gateways.Pair(t)
	ctx := context.Background()
	a.H.Login()
	b.H.WaitFor("web-2 knows the user", func() bool { return stored_accounts.NewStoredAccounts(apptest.DatabaseOf(b.H.Gateway)).HasUsers(ctx) })
	const ip = "203.0.113.64"
	x := decisions.IncidentOfRecord("TTTT-AAA4")
	// The record of a block of web-1 that web-2 never saw.
	if err := b.H.Stop(); err != nil {
		t.Fatal(err)
	}
	a.Block(ip, x, 15*time.Minute)
	a.H.WaitFor("web-1 wrote the record of its block", func() bool { return holds(t, a, contract.ClassIncidentBlocks, x.String()) })
	raws := rawRecords(t, a, "class = ? AND id = ?", contract.ClassIncidentBlocks, x)
	if len(raws) != 1 {
		t.Fatalf("%d records of the block", len(raws))
	}
	if err := a.H.Stop(); err != nil {
		t.Fatal(err)
	}
	b.Start(t)
	b.H.Login()
	// A record carries the begin of its block in whole seconds; wait for the
	// next second so the release is strictly after the block, also on a fast
	// machine where Stop + start + Login finish within one second.
	time.Sleep(1100 * time.Millisecond)
	// The record arrives in the middle of the release: after web-2 looked
	// at what it holds of the client, before it ends the blocks.
	target := b.H.Gateway
	var inWindow atomic.Bool
	defer apptest.SetTestClientBlocks(func(x *core.Gateway, done bool) {
		if x != target || done {
			return
		}
		go func() { _, _ = group_of_gateways.ClusterOf(target).Node().Take(raws[0]) }()
		for i := 0; i < 50 && b.Blocked(ip).IsZero(); i++ {
			time.Sleep(10 * time.Millisecond)
		}
		inWindow.Store(!b.Blocked(ip).IsZero())
	})()
	code, body := b.H.API("POST", "/behaviour/release", map[string]any{"ip": ip})
	if code != 200 {
		t.Fatalf("release on web-2: %d %s", code, body)
	}
	var res struct {
		BlocksEnded int `json:"blocks_ended"`
	}
	if err := json.Unmarshal(body, &res); err != nil {
		t.Fatal(err)
	}
	if inWindow.Load() {
		t.Error("the block of the record started in the middle of the release: the release does not hold the lock of the blocks from its look to its end")
	}
	time.Sleep(1500 * time.Millisecond)
	lifted := slices.Contains(recordIDs(t, b, contract.ClassLifts), x.String())
	switch {
	case res.BlocksEnded > 0 && (!lifted || !b.Blocked(ip).IsZero()):
		t.Errorf("the release ended %d blocks on web-2; lift for the group: %v, block running now: %q. A block ended here without its lift", res.BlocksEnded, lifted, b.Blocked(ip))
	case res.BlocksEnded == 0 && (!lifted || !b.Blocked(ip).IsZero()):
		t.Errorf("the release ended no block on web-2; lift: %v, block running now: %q, want the block of before the release lifted when its record came", lifted, b.Blocked(ip))
	}
}

// manyAgentCalls are the module settings for a test that calls the agent API often.
var manyAgentCalls = map[string]string{"agentapi": `{"requests_per_minute": 600}`}

// I3: an agent lifts a block on a node that does not run it. The group
// holds the block, so the lift is noted and ends it where it runs.
func TestAgentLiftsABlockTheNodeDoesNotRun(t *testing.T) {
	apptest.Parallel(t)
	nodes := group_of_gateways.NewGroup(t, "web-1", "web-2")
	a, b := nodes[0], nodes[1]
	b.MoreSettings = manyAgentCalls
	a.Start(t)
	b.Start(t)
	group_of_gateways.InService(t, a, b)
	// 192.0.2.10 is on the allowlist of the harness: web-2 holds the record
	// of the block and does not run it.
	const ip = "192.0.2.10"
	x := decisions.IncidentOfRecord("TTTT-AAA5")
	a.Block(ip, x, 15*time.Minute)
	// The record and what the node made of it: the lift of an agent asks
	// what the node applied (BlockHeld), a moment after the record came.
	b.H.WaitFor("web-2 holds the record of the block and applied it", func() bool {
		return holds(t, b, contract.ClassIncidentBlocks, x.String()) && apptest.BehaviourOf(b.H.Gateway).BlockHeld(x)
	})
	if got := b.Blocked(ip); !got.IsZero() {
		t.Fatalf("web-2 blocks an address of its own allowlist: %q", got)
	}
	w := b.AgentCall(t, "POST", "/agent/v0/incidents/"+x.String()+"/lift", `{"reason":"false alarm"}`)
	if w.Code != 200 {
		t.Fatalf("lift on web-2: %d %s", w.Code, w.Body)
	}
	if !strings.Contains(w.Body.String(), `"unblocked"`) {
		t.Errorf("the answer does not say that the incident is unblocked: %s", w.Body)
	}
	a.H.WaitFor("web-1 ended the block the agent lifted on web-2", func() bool { return a.Blocked(ip).IsZero() })
	// The lift counts on web-2 although no block ended there: its event is
	// written, and it is one write of the token's budget.
	b.H.Flush()
	evs, err := stored_events.EventsByIncident(context.Background(), apptest.DatabaseOf(b.H.Gateway), x, 20)
	if err != nil || !slices.ContainsFunc(evs, func(e *stored_events.EventRow) bool { return e.Type == events.BlockLifted }) {
		t.Errorf("web-2 wrote no event of the lift (%d events of the incident, %v)", len(evs), err)
	}
	for _, g := range []*group_of_gateways.GroupNode{a, b} {
		g := g
		g.H.WaitFor(g.Name+" holds the lift and no record of the block", func() bool {
			return holds(t, g, contract.ClassLifts, x.String()) && holds(t, g, contract.ClassIncidentBlocks)
		})
	}
	// A second lift finds nothing to lift.
	if w := b.AgentCall(t, "POST", "/agent/v0/incidents/"+x.String()+"/lift", `{"reason":"once more"}`); w.Code != 200 || !strings.Contains(w.Body.String(), `"unblocked"`) {
		t.Errorf("second lift on web-2: %d %s", w.Code, w.Body)
	}
}

// o, the agent path: the block an agent sets draws its number through the
// node, which gives none it knows.
func TestAgentBlockDrawsNoKnownIncidentNumber(t *testing.T) {
	apptest.Parallel(t)
	nodes := group_of_gateways.NewGroup(t, "web-1", "web-2")
	a, b := nodes[0], nodes[1]
	b.MoreSettings = manyAgentCalls
	a.Start(t)
	b.Start(t)
	group_of_gateways.InService(t, a, b)
	known, fresh := decisions.IncidentOfRecord("TTTT-AAA6"), decisions.IncidentOfRecord("TTTT-AAA7")
	a.Block("192.0.2.10", known, 15*time.Minute)
	b.H.WaitFor("web-2 holds the record of the block", func() bool { return holds(t, b, contract.ClassIncidentBlocks, known.String()) })
	// The event the agent names: a request the WAF stops.
	const attacker = "203.0.113.57"
	b.H.Visit("GET", "/?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E", attacker, "", "")
	b.H.Flush()
	rows, _, err := stored_events.ListEvents(t.Context(), apptest.DatabaseOf(b.H.Gateway), stored_events.EventFilter{IP: attacker}, 0, 10)
	if err != nil || len(rows) == 0 {
		t.Fatalf("no event of %s: %v", attacker, err)
	}
	var drawn atomic.Int32
	apptest.BehaviourOf(b.H.Gateway).Engine.DrawIncidents(func() decisions.Incident {
		if drawn.Add(1) == 1 {
			return known
		}
		return fresh
	})
	w := b.AgentCall(t, "POST", "/agent/v0/blocks", fmt.Sprintf(`{"target":{"event_id":"%s"},"duration_s":3600,"reason":"scanner, checked by hand"}`, rows[0].ID))
	var res contractapi.BlockResult
	if err := json.Unmarshal(w.Body.Bytes(), &res); err != nil || w.Code != 200 {
		t.Fatalf("block on web-2: %d %s (%v)", w.Code, w.Body, err)
	}
	if res.Incident != fresh || drawn.Load() != 2 {
		t.Errorf("the agent block has the number %s after %d draws, want %s: the first number is one of a block record", res.Incident, drawn.Load(), fresh)
	}
}

// A lift whose write fails does not hold back the lifts noted after it,
// and a lift under a number no node would take is dropped, not tried for
// ever.
func TestOneFailingLiftDoesNotHoldTheOthersBack(t *testing.T) {
	a, b := group_of_gateways.Pair(t)
	ctx := context.Background()
	group_of_gateways.InService(t, a, b)
	stuck, good, bad := decisions.IncidentOfRecord("UUUU-AAA2"), decisions.IncidentOfRecord("UUUU-AAA3"), decisions.IncidentOfRecord("no incident number")
	target := a.H.Gateway
	defer apptest.SetTestLiftWrite(func(x *core.Gateway, incident decisions.Incident) error {
		if x == target && incident == stuck {
			return errors.New("test: this one lift is not written")
		}
		return nil
	})()
	now := time.Now()
	for i, id := range []string{stuck.String(), bad.String(), good.String()} {
		if err := stored_events.LiftIncidents(ctx, apptest.DatabaseOf(a.H.Gateway), now.Add(time.Duration(i)*time.Millisecond), decisions.IncidentOfRecord(id)); err != nil {
			t.Fatal(err)
		}
	}
	b.H.WaitFor("web-2 took the lift noted after the one that fails", func() bool { return holds(t, b, contract.ClassLifts, good.String()) })
	a.H.WaitFor("web-1 dropped the lift no node would take", func() bool { return !apptest.DatabaseOf(a.H.Gateway).LiftNoted(bad) })
	if !apptest.DatabaseOf(a.H.Gateway).LiftNoted(stuck) {
		t.Error("the lift whose write fails is no longer noted")
	}
	if refused := group_of_gateways.NodeOf(b.H).Rejected.Load(); refused != 0 {
		t.Errorf("web-2 refused %d records: the lift under a wrong number was written", refused)
	}
}

// A block that runs again after an allowlist entry ended it for a while can
// be released, in the dashboard and by an agent, although its incident
// reads unblocked: the entry ended the block without a lift, which is
// right, and marked the incident.
func TestBlockThatRunsAgainAfterAnAllowlistEntryCanBeReleased(t *testing.T) {
	apptest.Parallel(t)
	nodes := group_of_gateways.NewGroup(t, "web-1", "web-2")
	a, b := nodes[0], nodes[1]
	b.MoreSettings = manyAgentCalls
	a.Start(t)
	b.Start(t)
	ctx := context.Background()
	b.H.Login()
	group_of_gateways.InService(t, a, b)
	blocks := map[string]decisions.Incident{"203.0.113.66": decisions.IncidentOfRecord("VVVV-AAA2"), "203.0.113.67": decisions.IncidentOfRecord("VVVV-AAA3")}
	var entries []*store.AllowEntry
	for ip, incident := range blocks {
		a.Block(ip, incident, 15*time.Minute)
		b.H.WaitFor("web-2 runs the block "+incident.String(), func() bool { return b.Blocked(ip) == incident })
		e := &store.AllowEntry{IP: ip, Label: "for a while", Level: allow.NoBlock, Expires: allow.Never, CreatedAt: time.Now(), Source: author.Dashboard}
		if err := apptest.DatabaseOf(b.H.Gateway).AddAllow(ctx, e); err != nil {
			t.Fatal(err)
		}
		entries = append(entries, e)
	}
	for ip, incident := range blocks {
		for _, g := range []*group_of_gateways.GroupNode{a, b} {
			g := g
			g.H.WaitFor(g.Name+" ended the block "+incident.String()+" by the allowlist", func() bool { return g.Blocked(ip).IsZero() })
		}
		b.H.WaitFor("web-2 holds the incident "+incident.String()+" as unblocked", func() bool {
			apptest.BehaviourOf(b.H.Gateway).FlushBlocks()
			in, err := stored_events.GetIncident(ctx, apptest.DatabaseOf(b.H.Gateway), incident)
			return err == nil && in.Status == "unblocked"
		})
	}
	for _, e := range entries {
		if err := apptest.DatabaseOf(b.H.Gateway).DeleteAllow(ctx, e.ID); err != nil {
			t.Fatal(err)
		}
	}
	for ip, incident := range blocks {
		for _, g := range []*group_of_gateways.GroupNode{a, b} {
			g := g
			g.H.WaitFor(g.Name+" runs the block "+incident.String()+" again", func() bool { return g.Blocked(ip) == incident })
		}
	}
	// In the dashboard.
	if code, body := b.H.API("POST", "/incidents/VVVV-AAA2/unblock", map[string]any{}); code != 200 {
		t.Fatalf("unblock in the dashboard of web-2 of a block that runs: %d %s", code, body)
	}
	// By an agent.
	if w := b.AgentCall(t, "POST", "/agent/v0/incidents/VVVV-AAA3/lift", `{"reason":"false alarm"}`); w.Code != 200 {
		t.Fatalf("lift by an agent on web-2 of a block that runs: %d %s", w.Code, w.Body)
	}
	for ip, incident := range blocks {
		for _, g := range []*group_of_gateways.GroupNode{a, b} {
			g := g
			g.H.WaitFor(g.Name+" ended the released block "+incident.String(), func() bool {
				return g.Blocked(ip).IsZero() && slices.Contains(recordIDs(t, g, contract.ClassLifts), incident.String())
			})
		}
	}
	// A second release finds nothing to release.
	if code, body := b.H.API("POST", "/incidents/VVVV-AAA2/unblock", map[string]any{}); code != 409 {
		t.Errorf("second unblock: %d %s, want 409", code, body)
	}
}

// keptRow reads the kept block of a client from the store of a node.
func keptRow(t *testing.T, g *group_of_gateways.GroupNode, ip string) events.ActiveBlock {
	t.Helper()
	apptest.BehaviourOf(g.H.Gateway).FlushBlocks()
	rows, err := stored_blocks.NewStoredBlocks(apptest.DatabaseOf(g.H.Gateway)).List(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range rows {
		if r.ClientKey == ip {
			return r
		}
	}
	t.Fatalf("%s keeps no block of %s", g.Name, ip)
	return events.ActiveBlock{}
}

// keeps reports whether the node keeps a row for the block of every address.
// A block runs a moment before its row is queued for the writer (the engine
// never waits for the disk), so a test that reads the rows waits for them.
func keeps(t *testing.T, g *group_of_gateways.GroupNode, ips ...string) bool {
	t.Helper()
	apptest.BehaviourOf(g.H.Gateway).FlushBlocks()
	rows, err := stored_blocks.NewStoredBlocks(apptest.DatabaseOf(g.H.Gateway)).List(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for _, ip := range ips {
		if !slices.ContainsFunc(rows, func(r events.ActiveBlock) bool { return r.ClientKey == ip }) {
			return false
		}
	}
	return true
}

// A kept block comes back with a restart when its row outlived its end (the
// write that removes it was dropped, the node was stopped before it, a
// backup was put back). It must not run: a block whose incident is lifted,
// by a record or by a release made here that waits for the group, and a
// block of another node the node holds no record of.
func TestKeptBlockThatMustNotRunEndsAtTheStart(t *testing.T) {
	a, b := group_of_gateways.Pair(t)
	ctx := context.Background()
	b.H.Login()
	group_of_gateways.InService(t, a, b)
	// Four kept blocks on web-2, hosting addresses of the geo fixture.
	const (
		ipOwn    = "203.0.113.56" // of web-2, lifted in the group
		ipLifted = "203.0.113.57" // of web-1, lifted in the group
		ipLost   = "203.0.113.58" // of web-1, its record gone from web-2
		ipNoted  = "203.0.113.59" // of web-2, released there, the lift not written
	)
	var (
		own    = decisions.IncidentOfRecord("WWWW-AAA5")
		lifted = decisions.IncidentOfRecord("WWWW-AAA2")
		lost   = decisions.IncidentOfRecord("WWWW-AAA3")
		noted  = decisions.IncidentOfRecord("WWWW-AAA4")
	)
	// No lift of web-2 is written, also not after its restart.
	defer apptest.SetTestLiftWrite(func(x *core.Gateway, _ decisions.Incident) error {
		if group_of_gateways.ClusterOf(x).Node().Name() == "web-2" {
			return errors.New("test: web-2 writes no lift")
		}
		return nil
	})()
	a.Block(ipLifted, lifted, 48*time.Hour)
	a.Block(ipLost, lost, 48*time.Hour)
	b.Block(ipNoted, noted, 48*time.Hour)
	b.Block(ipOwn, own, 48*time.Hour)
	b.H.WaitFor("web-2 runs the four blocks", func() bool {
		return b.Blocked(ipLifted) == lifted && b.Blocked(ipLost) == lost && b.Blocked(ipNoted) == noted && b.Blocked(ipOwn) == own &&
			holds(t, b, contract.ClassIncidentBlocks, lifted.String(), lost.String(), noted.String(), own.String()) && keeps(t, b, ipLifted, ipLost, ipNoted, ipOwn)
	})
	rowLifted, rowLost, rowNoted, rowOwn := keptRow(t, b, ipLifted), keptRow(t, b, ipLost), keptRow(t, b, ipNoted), keptRow(t, b, ipOwn)
	if err := stored_events.LiftIncidents(ctx, apptest.DatabaseOf(a.H.Gateway), time.Now(), lifted, own); err != nil {
		t.Fatal(err)
	}
	b.H.WaitFor("web-2 took the lifts", func() bool {
		return b.Blocked(ipLifted).IsZero() && b.Blocked(ipOwn).IsZero() && holds(t, b, contract.ClassLifts, lifted.String(), own.String())
	})
	b.Release(t, ipNoted)
	if !b.Blocked(ipNoted).IsZero() || !apptest.DatabaseOf(b.H.Gateway).LiftNoted(noted) {
		t.Fatal("the release on web-2 did not end the block or is not noted")
	}
	apptest.BehaviourOf(b.H.Gateway).FlushBlocks()
	if err := b.H.Stop(); err != nil {
		t.Fatal(err)
	}
	group_of_gateways.ExecCluster(t, b.ClusterDir(), `DELETE FROM records WHERE class = ? AND id = ?`, contract.ClassIncidentBlocks, lost)
	b.PutKept(t, group_of_gateways.KeptTaken, rowLifted, rowLost)
	b.PutKept(t, group_of_gateways.KeptOwn, rowNoted, rowOwn)
	b.Start(t)
	// The first round of web-2 ran before its mesh.
	for ip, why := range map[string]string{ipOwn: "web-2 decided it, and the group holds its lift", ipLifted: "the group holds its lift", ipLost: "web-2 did not decide it and holds no record of it", ipNoted: "it was released on web-2, and the lift waits"} {
		if got := b.Blocked(ip); !got.IsZero() {
			t.Errorf("after its restart web-2 runs %q for %s: %s", got, ip, why)
		}
	}
	time.Sleep(1500 * time.Millisecond)
	if ids := recordIDs(t, a, contract.ClassIncidentBlocks); slices.Contains(ids, own.String()) || slices.Contains(ids, lifted.String()) {
		t.Errorf("web-1 holds the block records %v: web-2 wrote a lifted block to the group again", ids)
	}
	for _, ip := range []string{ipOwn, ipLifted, ipLost, ipNoted} {
		if got := b.Blocked(ip); !got.IsZero() {
			t.Errorf("web-2 runs %q for %s a moment after its restart", got, ip)
		}
	}
	apptest.BehaviourOf(b.H.Gateway).FlushBlocks()
	if rows, err := stored_blocks.NewStoredBlocks(apptest.DatabaseOf(b.H.Gateway)).List(ctx); err != nil || len(rows) != 0 {
		t.Errorf("web-2 still keeps %d blocks (%v), want none: the rows go with the blocks", len(rows), err)
	}
	// Ended, not lifted: the block web-2 lost the record of runs on web-1,
	// and nobody wrote a lift for it.
	if got := a.Blocked(ipLost); got != lost {
		t.Errorf("web-1 runs %q for the block web-2 lost the record of, want %q", got, lost)
	}
	if slices.Contains(recordIDs(t, a, contract.ClassLifts), lost.String()) {
		t.Error("a lift was written for a block that nobody released")
	}
	if in, err := stored_events.GetIncident(ctx, apptest.DatabaseOf(b.H.Gateway), lost); err != nil || in.Status != "blocked" {
		t.Errorf("web-2 holds the incident of that block as %+v (%v), want blocked: the block ended here without a lift", in, err)
	}
}

// With a block table that is full and more block records than it takes,
// the round starts none: each start would drop another block that runs.
func TestRoundStartsNoBlockTheTableHasNoRoomFor(t *testing.T) {
	a, b := group_of_gateways.Pair(t)
	group_of_gateways.InService(t, a, b)
	apptest.BehaviourOf(b.H.Gateway).Engine.SetBlockCapacity(32) // one block in each of its 32 parts
	const n = 96
	for i := 0; i < n; i++ {
		a.Block(fmt.Sprintf("198.18.7.%d", i+1), decisions.IncidentOfRecord(fmt.Sprintf("XXXX-%04d", 2222+i)), 15*time.Minute)
	}
	b.H.WaitFor("web-2 holds every record", func() bool { return len(recordIDs(t, b, contract.ClassIncidentBlocks)) == n })
	time.Sleep(time.Second)
	var starts atomic.Int32
	target := b.H.Gateway
	undo := apptest.SetTestBlockRuns(func(x *core.Gateway, _ decisions.Incident) {
		if x == target {
			starts.Add(1)
		}
	})
	time.Sleep(2 * time.Second)
	undo()
	if got := starts.Load(); got != 0 {
		t.Errorf("web-2 started %d blocks in two seconds with a full table: each dropped one that ran", got)
	}
	running := len(apptest.BehaviourOf(b.H.Gateway).Engine.RunningBlocks())
	if running == 0 || running > 32 {
		t.Errorf("web-2 runs %d blocks, want as many as its table takes (at most 32)", running)
	}
}

// A kept block that does not say who decided it (a row of a build before
// the mark, as a gateway updated from 0.1.0-alpha.6 holds it) is this
// gateway's own: it runs after the update, and when the gateway joins a
// group it hands it over. A block it took from a group it was in is none
// of its own.
func TestSingleGatewayOwnsItsKeptBlocksWhenItJoinsAGroup(t *testing.T) {
	apptest.Parallel(t)
	g := group_of_gateways.NewGroup(t, "web-1")[0]
	const ip, ipTaken = "203.0.113.57", "203.0.113.58"
	incident, taken := decisions.IncidentOfRecord("YYYY-AAA2"), decisions.IncidentOfRecord("YYYY-AAA3")
	single := func() *apptest.Harness { return apptest.New(t, apptest.Options{Dir: g.Dir}) }
	h := single()
	if err := h.Stop(); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	row := func(ip string, incident decisions.Incident) events.ActiveBlock {
		return events.ActiveBlock{ClientKey: ip, KeyBits: 32, NetClass: netclass.Hosting, Source: decisions.Dashboard, Level: 1, DurationS: 172800,
			Since: now.Format(time.RFC3339), Until: now.Add(48 * time.Hour).Format(time.RFC3339), Incident: incident}
	}
	g.PutKept(t, group_of_gateways.KeptUnmarked, row(ip, incident))
	g.PutKept(t, group_of_gateways.KeptTaken, row(ipTaken, taken))
	h = single()
	if bi, ok := apptest.BehaviourOf(h.Gateway).Engine.ActiveBlock(netip.MustParseAddr(ip)); !ok || bi.Incident != incident || bi.Taken {
		t.Fatalf("the single gateway runs %+v (%v), want its kept block as its own decision", bi, ok)
	}
	if bi, ok := apptest.BehaviourOf(h.Gateway).Engine.ActiveBlock(netip.MustParseAddr(ipTaken)); !ok || !bi.Taken {
		t.Fatalf("the single gateway runs %+v (%v) for the block it took from a group, want it as taken", bi, ok)
	}
	if rows, err := stored_blocks.NewStoredBlocks(apptest.DatabaseOf(h.Gateway)).Taken(context.Background()); err != nil || !slices.Equal(rows, []string{ipTaken}) {
		t.Fatalf("the single gateway keeps %v as taken (%v), want the one block it took", rows, err)
	}
	if err := h.Stop(); err != nil {
		t.Fatal(err)
	}
	// It joins a group.
	g.Start(t)
	g.H.WaitFor("the node handed its kept block to the group", func() bool { return holds(t, g, contract.ClassIncidentBlocks, incident.String()) })
	if got := g.Blocked(ip); got != incident {
		t.Errorf("the node runs %q, want its kept block", got)
	}
	if got := g.Blocked(ipTaken); !got.IsZero() {
		t.Errorf("the node runs %q: a block of another node it holds no record of", got)
	}
}

// The blocks from before an erasure end on a node that takes the erasure
// also when it cannot erase what its store holds of the address.
func TestErasureEndsTheBlocksAlsoWhenTheStoreFails(t *testing.T) {
	apptest.Parallel(t)
	a, b := group_of_gateways.Pair(t)
	group_of_gateways.InService(t, a, b)
	const ip = "203.0.113.69"
	x := decisions.IncidentOfRecord("ZZZZ-AAA4")
	a.Block(ip, x, 15*time.Minute)
	b.H.WaitFor("web-2 runs the block", func() bool { return b.Blocked(ip) == x })
	// The erasure in the store of web-2 fails: one of its tables is away.
	db := apptest.DatabaseOf(b.H.Gateway).DB()
	if _, err := db.Exec(`ALTER TABLE exceptions RENAME TO exceptions_away`); err != nil {
		t.Fatal(err)
	}
	defer db.Exec(`ALTER TABLE exceptions_away RENAME TO exceptions`)
	// The erasure, as a record of web-1: no dashboard, so no lift ends the
	// block instead.
	if err := a.H.Stop(); err != nil {
		t.Fatal(err)
	}
	a.WriteStopped(t, nil, func(n *mesh.Node) {
		if _, err := n.Publish(contract.ClassErasure, ip, &contract.Erasure{IP: ip, Node: "web-1"}, false, time.Now().Add(contract.ErasureKeepS*time.Second)); err != nil {
			t.Fatal(err)
		}
	})
	a.Start(t)
	b.H.WaitFor("web-2 ended the block from before the erasure", func() bool {
		return holds(t, b, contract.ClassErasure, ip) && b.Blocked(ip).IsZero() && holds(t, b, contract.ClassIncidentBlocks)
	})
	if lifts := recordIDs(t, b, contract.ClassLifts); len(lifts) != 0 {
		t.Errorf("web-2 holds the lifts %v: the block ended by a lift, not by the erasure", lifts)
	}
}

// An agent lifts an incident that has a block: one the engine runs or the
// group holds a record of. Before the record of the block arrived the node
// cannot say that, answers 409, and the agent tries again; the incident of
// a single refused request has no block and is never lifted.
func TestAgentLiftsOnlyAnIncidentThatHasABlock(t *testing.T) {
	apptest.Parallel(t)
	nodes := group_of_gateways.NewGroup(t, "web-1", "web-2")
	a, b := nodes[0], nodes[1]
	b.MoreSettings = manyAgentCalls
	a.Start(t)
	b.Start(t)
	group_of_gateways.InService(t, a, b)
	const ip = "203.0.113.70"
	x := decisions.IncidentOfRecord("ZZZZ-AAA5")
	apptest.BehaviourOf(a.H.Gateway).SetGroupBlocksMax(0) // web-1 has not written the record
	a.Block(ip, x, 15*time.Minute)
	// The incident travelled with the events of web-1.
	if err := stored_events.InsertIncident(store.Foreign(context.Background()), apptest.DatabaseOf(b.H.Gateway), &stored_events.Incident{Incident: x, Time: time.Now(), IP: ip, Status: "blocked", Sources: []decisions.Source{decisions.Dashboard}}); err != nil {
		t.Fatal(err)
	}
	lift := func(incident decisions.Incident) *httptest.ResponseRecorder {
		return b.AgentCall(t, "POST", "/agent/v0/incidents/"+incident.String()+"/lift", `{"reason":"false alarm"}`)
	}
	if w := lift(x); w.Code != 409 || !strings.Contains(w.Body.String(), contractapi.CodeNoRunningBlock) {
		t.Fatalf("lift on web-2 before the record of the block came: %d %s, want 409", w.Code, w.Body)
	}
	// The incident of a single request the WAF refused.
	const attacker = "203.0.113.57"
	b.H.Visit("GET", "/?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E", attacker, "", "")
	b.H.Flush()
	rows, _, err := stored_events.ListEvents(t.Context(), apptest.DatabaseOf(b.H.Gateway), stored_events.EventFilter{IP: attacker}, 0, 10)
	if err != nil || len(rows) == 0 || rows[0].Incident.IsZero() {
		t.Fatalf("no incident of %s: %v", attacker, err)
	}
	refused := rows[0].Incident
	if w := lift(refused); w.Code != 409 || !strings.Contains(w.Body.String(), contractapi.CodeNoRunningBlock) {
		t.Fatalf("lift of the incident of a refused request: %d %s, want 409", w.Code, w.Body)
	}
	if apptest.DatabaseOf(b.H.Gateway).LiftNoted(x) || apptest.DatabaseOf(b.H.Gateway).LiftNoted(refused) {
		t.Fatal("a lift is noted for an incident the node knows no block of")
	}
	// The record arrives, and the agent tries again.
	apptest.BehaviourOf(a.H.Gateway).SetGroupBlocksMax(20000)
	// The record and what the node made of it: the lift of an agent asks
	// what the node applied (BlockHeld), a moment after the record came.
	b.H.WaitFor("web-2 holds the record of the block and applied it", func() bool {
		return holds(t, b, contract.ClassIncidentBlocks, x.String()) && apptest.BehaviourOf(b.H.Gateway).BlockHeld(x)
	})
	if w := lift(x); w.Code != 200 {
		t.Fatalf("lift on web-2 when it holds the record: %d %s", w.Code, w.Body)
	}
	a.H.WaitFor("web-1 ended its block by the lift of the agent", func() bool { return a.Blocked(ip).IsZero() && holds(t, a, contract.ClassLifts, x.String()) })
	time.Sleep(600 * time.Millisecond)
	if lifts := recordIDs(t, a, contract.ClassLifts); !slices.Equal(lifts, []string{x.String()}) {
		t.Errorf("the group holds the lifts %v, want the one of the block", lifts)
	}
}

// The whole way, through the detector: a client trips a scenario on one
// node, the block and its incident reach the other node, and a release in
// the dashboard there ends the block on both.
func TestBlockOfADetectorIsReleasedOnAnotherNode(t *testing.T) {
	apptest.Parallel(t)
	nodes := group_of_gateways.NewGroup(t, "web-1", "web-2")
	a, b := nodes[0], nodes[1]
	ctx := context.Background()
	for _, g := range nodes {
		g.Mode = "review"
		g.MoreSettings = map[string]string{"behaviour": `{"presets": ["wordpress"], "scenarios": {"login_bruteforce": {"mode": "block"}}}`}
		g.Start(t)
		// Scenarios act only after the learning period.
		if err := apptest.SetInstalledAt(ctx, g.H.Gateway, time.Now().Add(-30*24*time.Hour)); err != nil {
			t.Fatal(err)
		}
	}
	b.H.Login()
	group_of_gateways.InService(t, a, b)
	const attacker = "198.51.100.7"
	for i := 0; i < 5; i++ {
		// The fake app answers 200: WordPress shows the form again, a failed login.
		if r := a.H.Visit("POST", "/wp-login.php", attacker, "application/x-www-form-urlencoded", "log=admin&pwd=x"); r.StatusCode != 200 {
			t.Fatalf("attempt %d on web-1: %d", i+1, r.StatusCode)
		}
	}
	r := a.H.Visit("GET", "/", attacker, "", "")
	incident := r.Header.Get("X-Schild-Incident")
	if r.StatusCode != 403 || incident == "" {
		t.Fatalf("web-1 does not block the client: %d", r.StatusCode)
	}
	a.H.Flush()
	b.H.WaitFor("web-2 blocks the client under the incident of web-1", func() bool { return b.Blocked(attacker) == decisions.IncidentOfRecord(incident) })
	if r := b.H.Visit("GET", "/", attacker, "", ""); r.StatusCode != 403 || r.Header.Get("X-Schild-Incident") != incident {
		t.Fatalf("a request of the client on web-2: %d, incident %q", r.StatusCode, r.Header.Get("X-Schild-Incident"))
	}
	b.H.WaitFor("web-2 holds the incident as web-1 wrote it", func() bool {
		in, err := stored_events.GetIncident(ctx, apptest.DatabaseOf(b.H.Gateway), decisions.IncidentOfRecord(incident))
		return err == nil && strings.Contains(in.Reason, "login_bruteforce")
	})
	blk, err := contract.DecodeIncidentBlock(func() *contract.Record {
		recs, _ := group_of_gateways.NodeOf(b.H).State(contract.ClassIncidentBlocks)
		for _, rec := range recs {
			if rec.ID == incident {
				return rec
			}
		}
		return &contract.Record{}
	}())
	if err != nil || blk.Source != decisions.Behaviour("login_bruteforce") || blk.Node != "web-1" || blk.Client != attacker {
		t.Fatalf("the record of the block on web-2: %+v (%v)", blk, err)
	}
	if code, body := b.H.API("POST", "/incidents/"+incident+"/unblock", map[string]any{}); code != 200 {
		t.Fatalf("unblock on web-2: %d %s", code, body)
	}
	for _, g := range []*group_of_gateways.GroupNode{a, b} {
		g := g
		g.H.WaitFor(g.Name+" serves the client again", func() bool {
			return g.Blocked(attacker).IsZero() && holds(t, g, contract.ClassLifts, incident) && holds(t, g, contract.ClassIncidentBlocks)
		})
	}
	if r := a.H.Visit("GET", "/", attacker, "", ""); r.StatusCode != 200 {
		t.Errorf("a request of the released client on web-1: %d", r.StatusCode)
	}
}

// "Freigeben" of an incident in the dashboard means the client: every block
// the node holds for that client is lifted with it, one lift per incident.
// Two nodes often block one client at the same moment under two incidents;
// releasing one of them, on a third node or on one of the two, leaves the
// client unblocked on every node. It is no release of the address.
func TestFreigebenLiftsEveryBlockOfTheClient(t *testing.T) {
	nodes := trio(t)
	a, b, c := nodes[0], nodes[1], nodes[2]
	ctx := context.Background()
	for _, g := range nodes {
		g.H.Login()
	}
	group_of_gateways.InService(t, nodes...)
	start := time.Now()
	// What runs for the client on the releasing node when the unblock has
	// acted and still holds the lock of the blocks.
	var after atomic.Pointer[decisions.Incident]
	var watch atomic.Pointer[core.Gateway]
	var watched atomic.Value
	defer apptest.SetTestClientBlocks(func(x *core.Gateway, done bool) {
		if done && x == watch.Load() {
			bi, _ := apptest.BehaviourOf(x).Engine.ActiveBlock(netip.MustParseAddr(watched.Load().(string)))
			after.Store(&bi.Incident)
		}
	})()
	for _, tc := range []struct {
		ip, x, y string
		on       *group_of_gateways.GroupNode
		click    string
	}{
		{"203.0.113.71", "FRGB-AAA2", "FRGB-AAA3", c, "FRGB-AAA2"}, // on a third node
		{"203.0.113.72", "FRGB-AAA4", "FRGB-AAA5", a, "FRGB-AAA5"}, // on one of the two, the incident of the other
	} {
		a.Block(tc.ip, decisions.IncidentOfRecord(tc.x), 15*time.Minute)
		b.Block(tc.ip, decisions.IncidentOfRecord(tc.y), 15*time.Minute)
		for _, g := range nodes {
			g := g
			g.H.WaitFor(g.Name+" holds both blocks of "+tc.ip, func() bool {
				return slices.Contains(recordIDs(t, g, contract.ClassIncidentBlocks), tc.x) && slices.Contains(recordIDs(t, g, contract.ClassIncidentBlocks), tc.y) && !g.Blocked(tc.ip).IsZero()
			})
		}
		// The node holds the incident of the other block too (it wrote it,
		// or took it with the record).
		for _, incident := range []string{tc.x, tc.y} {
			if err := stored_events.InsertIncident(store.Foreign(ctx), apptest.DatabaseOf(tc.on.H.Gateway), &stored_events.Incident{Incident: decisions.IncidentOfRecord(incident), Time: time.Now(), IP: tc.ip, Status: "blocked", Sources: []decisions.Source{decisions.Dashboard}}); err != nil {
				t.Fatal(err)
			}
		}
		after.Store(nil)
		watched.Store(tc.ip)
		watch.Store(tc.on.H.Gateway)
		tc.on.Unblock(t, decisions.IncidentOfRecord(tc.click), tc.ip)
		watch.Store(nil)
		// The other blocks of the client end in the step of the unblock,
		// not with the next round: only the clicked one may still run then.
		if got := after.Load(); got != nil && !got.IsZero() && got.String() != tc.click {
			t.Errorf("%s still runs %q for %s when the unblock of %s has acted, under the lock", tc.on.Name, got, tc.ip, tc.click)
		}
		if got := tc.on.Blocked(tc.ip); !got.IsZero() {
			t.Errorf("%s runs %q for %s right after Freigeben there, want no block of the client", tc.on.Name, got, tc.ip)
		}
		for _, g := range nodes {
			g := g
			g.H.WaitFor(g.Name+" serves "+tc.ip+" again and holds a lift for each of its incidents", func() bool {
				lifts, blocks := recordIDs(t, g, contract.ClassLifts), recordIDs(t, g, contract.ClassIncidentBlocks)
				return g.Blocked(tc.ip).IsZero() && slices.Contains(lifts, tc.x) && slices.Contains(lifts, tc.y) && !slices.Contains(blocks, tc.x) && !slices.Contains(blocks, tc.y)
			})
		}
		// The other incident reads unblocked too where the person released.
		other := tc.x
		if other == tc.click {
			other = tc.y
		}
		if in, err := stored_events.GetIncident(ctx, apptest.DatabaseOf(tc.on.H.Gateway), decisions.IncidentOfRecord(other)); err != nil || in.Status != "unblocked" {
			t.Errorf("%s: the incident %s of the other block is %+v (%v), want unblocked", tc.on.Name, other, in, err)
		}
		notReleased(t, tc.ip, start, nodes...)
	}
	time.Sleep(time.Second)
	for _, g := range nodes {
		lifts, err := group_of_gateways.NodeOf(g.H).State(contract.ClassLifts)
		if err != nil || len(lifts) != 4 {
			t.Fatalf("%s holds %d lifts (%v), want one for each of the four incidents", g.Name, len(lifts), err)
		}
		for _, l := range lifts {
			want := group_of_gateways.NodeOf(c.H).ID()
			if l.ID == "FRGB-AAA4" || l.ID == "FRGB-AAA5" {
				want = group_of_gateways.NodeOf(a.H).ID()
			}
			if l.Origin != want {
				t.Errorf("%s: the lift of %s is written by %s, want by the node the person released on", g.Name, l.ID, group_of_gateways.NodeOf(g.H).PeerName(l.Origin))
			}
		}
		for _, ip := range []string{"203.0.113.71", "203.0.113.72"} {
			if got := g.Blocked(ip); !got.IsZero() {
				t.Errorf("%s runs %q for %s a second after Freigeben", g.Name, got, ip)
			}
		}
	}
}

// A block that arrives after a person released its client: a twin another
// node decided before it knew of the release.
//
// The node the release was made on knows the client as released. When the
// record of the twin reaches it, the block is one of before the release,
// and the node writes its lift (contracts/cluster.md, lifts: a release
// covers the blocks of before). So the twin runs on no node, after
// "Freigeben" and after "Adresse freigeben" alike, and it does not come
// back when the exception of "Freigeben" is over.
func TestBlockThatArrivesAfterARelease(t *testing.T) {
	apptest.Parallel(t)
	a, b := group_of_gateways.Pair(t)
	a.H.Login()
	group_of_gateways.InService(t, a, b)
	apptest.BehaviourOf(b.H.Gateway).SetGroupBlocksMax(0) // the twins of web-2 are not written yet
	const (
		ipA, xA, yA = "203.0.113.73", "TWNS-AAA2", "TWNS-AAA3" // Freigeben
		ipB, xB, yB = "203.0.113.74", "TWNS-AAA4", "TWNS-AAA5" // Adresse freigeben
	)
	for ip, twins := range map[string][2]string{ipA: {xA, yA}, ipB: {xB, yB}} {
		a.BlockAgent(ip, decisions.IncidentOfRecord(twins[0]))
		b.BlockAgent(ip, decisions.IncidentOfRecord(twins[1]))
		b.H.WaitFor("web-2 holds the block of web-1 for "+ip, func() bool {
			return slices.Contains(recordIDs(t, b, contract.ClassIncidentBlocks), twins[0]) && apptest.BehaviourOf(b.H.Gateway).BlockHeld(decisions.IncidentOfRecord(twins[0]))
		})
	}
	// A person releases seconds after the blocks began; a record carries
	// the begin of its block in whole seconds.
	time.Sleep(1100 * time.Millisecond)
	a.UnblockOf(t, decisions.IncidentOfRecord(xA), ipA, agentSource)
	a.Release(t, ipB)
	if !a.Blocked(ipA).IsZero() || !a.Blocked(ipB).IsZero() {
		t.Fatalf("web-1 runs %q and %q after the releases", a.Blocked(ipA), a.Blocked(ipB))
	}
	b.H.WaitFor("web-2 took the lifts and the exception", func() bool {
		return holds(t, b, contract.ClassLifts, xA, xB) && apptest.ReleasedClientsOf(b.H.Gateway).Has(netip.MustParseAddr(ipA), agentSource, time.Now())
	})
	// Now web-2 writes its twins, and web-1 takes their records.
	apptest.BehaviourOf(b.H.Gateway).SetGroupBlocksMax(20000)
	for _, g := range []*group_of_gateways.GroupNode{a, b} {
		g := g
		g.H.WaitFor(g.Name+" holds the lifts of both twins and runs neither", func() bool {
			return holds(t, g, contract.ClassLifts, xA, xB, yA, yB) && g.Blocked(ipA).IsZero() && g.Blocked(ipB).IsZero()
		})
	}
	time.Sleep(1500 * time.Millisecond)
	for _, g := range []*group_of_gateways.GroupNode{a, b} {
		if ids := recordIDs(t, g, contract.ClassIncidentBlocks); len(ids) != 0 {
			t.Errorf("%s still holds the block records %v", g.Name, ids)
		}
		for _, ip := range []string{ipA, ipB} {
			if r := g.H.Visit("GET", "/", ip, "", ""); r.StatusCode != 200 || !g.Blocked(ip).IsZero() {
				t.Errorf("%s answers %d to the released client %s and runs %q", g.Name, r.StatusCode, ip, g.Blocked(ip))
			}
		}
	}
	// When the exception is over, no block of before the release is left
	// to run.
	for _, g := range []*group_of_gateways.GroupNode{a, b} {
		g.EndExceptions(t, ipA)
	}
	time.Sleep(1500 * time.Millisecond)
	for _, g := range []*group_of_gateways.GroupNode{a, b} {
		if got := g.Blocked(ipA); !got.IsZero() {
			t.Errorf("%s runs %q for the client released by Freigeben after its exception ended", g.Name, got)
		}
	}
}

// agentSource is the source of the blocks blockAgent sets.
var agentSource = decisions.Agent("tok")

// "Freigeben" finds the client by the block of the incident, not by the
// address stored with the incident: retention shortens that one to its /24,
// and the shortened address is the client key of somebody else.
func TestFreigebenFindsTheClientByItsBlockNotByTheStoredAddress(t *testing.T) {
	apptest.Parallel(t)
	a, b := group_of_gateways.Pair(t)
	a.H.Login()
	group_of_gateways.InService(t, a, b)
	const ip, short = "203.0.113.77", "203.0.113.0"
	x, y, z := decisions.IncidentOfRecord("SHRT-AAA2"), decisions.IncidentOfRecord("SHRT-AAA3"), decisions.IncidentOfRecord("SHRT-AAA4")
	a.Block(ip, x, 15*time.Minute)
	b.Block(ip, y, 15*time.Minute)
	a.Block(short, z, 15*time.Minute) // another client, at the address the first one is shortened to
	for _, g := range []*group_of_gateways.GroupNode{a, b} {
		g := g
		// Held and applied: the release finds the blocks the node applied.
		g.H.WaitFor(g.Name+" holds the three blocks", func() bool {
			held := apptest.BehaviourOf(g.H.Gateway).BlockHeld
			return holds(t, g, contract.ClassIncidentBlocks, x.String(), y.String(), z.String()) && held(x) && held(y) && held(z) && g.Blocked(short) == z
		})
	}
	// The incident as retention left it.
	a.AgedIncident(t, x, short, decisions.Dashboard)
	a.Unblock(t, x, short)
	for _, g := range []*group_of_gateways.GroupNode{a, b} {
		g := g
		g.H.WaitFor(g.Name+" serves the client of the incident again", func() bool { return g.Blocked(ip).IsZero() && holds(t, g, contract.ClassLifts, x.String(), y.String()) })
	}
	// An incident with a shortened address and no block this node knows:
	// the clicked incident alone.
	gone := decisions.IncidentOfRecord("SHRT-AAA5")
	a.AgedIncident(t, gone, short, decisions.Dashboard)
	a.Unblock(t, gone, short)
	// The lift of the clicked incident has to arrive on both nodes first:
	// on a busy CI machine it took longer than the second below, which is
	// there for a lift of the other client's block that must not follow.
	for _, g := range []*group_of_gateways.GroupNode{a, b} {
		g := g
		g.H.WaitFor(g.Name+" holds the lift of the clicked incident", func() bool {
			return slices.Contains(recordIDs(t, g, contract.ClassLifts), gone.String())
		})
	}
	time.Sleep(time.Second)
	for _, g := range []*group_of_gateways.GroupNode{a, b} {
		if got := g.Blocked(short); got != z {
			t.Errorf("%s runs %q for the other client at the shortened address, want its block %q", g.Name, got, z)
		}
		if lifts := recordIDs(t, g, contract.ClassLifts); slices.Contains(lifts, z.String()) || !slices.Contains(lifts, gone.String()) {
			t.Errorf("%s holds the lifts %v: the block of the other client was lifted, or the clicked incident was not", g.Name, lifts)
		}
	}
}

// "Freigeben" of the incident of a single refused request, which has no
// block: unblocked as on a single gateway, and no lift for the group.
func TestFreigebenOfAnIncidentWithoutABlockWritesNoLift(t *testing.T) {
	apptest.Parallel(t)
	a, b := group_of_gateways.Pair(t)
	ctx := context.Background()
	b.H.Login()
	group_of_gateways.InService(t, a, b)
	const attacker = "203.0.113.57"
	b.H.Visit("GET", "/?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E", attacker, "", "")
	b.H.Flush()
	rows, _, err := stored_events.ListEvents(ctx, apptest.DatabaseOf(b.H.Gateway), stored_events.EventFilter{IP: attacker}, 0, 10)
	if err != nil || len(rows) == 0 || rows[0].Incident.IsZero() {
		t.Fatalf("no incident of %s: %v", attacker, err)
	}
	incident := rows[0].Incident
	if code, body := b.H.API("POST", "/incidents/"+incident.String()+"/unblock", map[string]any{}); code != 200 {
		t.Fatalf("unblock on web-2: %d %s", code, body)
	}
	if in, err := stored_events.GetIncident(ctx, apptest.DatabaseOf(b.H.Gateway), incident); err != nil || in.Status != "unblocked" {
		t.Fatalf("the incident is %+v (%v), want unblocked", in, err)
	}
	time.Sleep(time.Second)
	for _, g := range []*group_of_gateways.GroupNode{a, b} {
		if lifts := recordIDs(t, g, contract.ClassLifts); len(lifts) != 0 || apptest.DatabaseOf(g.H.Gateway).LiftNoted(incident) {
			t.Errorf("%s holds the lifts %v (noted: %v) for an incident that never had a block", g.Name, lifts, apptest.DatabaseOf(g.H.Gateway).LiftNoted(incident))
		}
	}
}

// A node that takes a lift stores the incident as unblocked, also when the
// block does not run there any more: the exception of a "Freigeben" made on
// another node arrived first and ended the block without a word. The node
// that decided the block wrote the incident, so its change travels; on a
// third node it is no news of that node.
func TestLiftMarksTheIncidentWhereTheBlockEndedBefore(t *testing.T) {
	nodes := trio(t)
	a, b, c := nodes[0], nodes[1], nodes[2]
	ctx := context.Background()
	b.H.Login()
	group_of_gateways.InService(t, nodes...)
	var fail atomic.Bool
	fail.Store(true)
	defer apptest.SetTestLiftWrite(func(x *core.Gateway, _ decisions.Incident) error {
		if x == b.H.Gateway && fail.Load() {
			return errors.New("test: the lift of web-2 is late")
		}
		return nil
	})()
	const ip = "203.0.113.78"
	x := decisions.IncidentOfRecord("LFTM-AAA2")
	a.BlockAgent(ip, x)
	// web-1 decided the block and wrote its incident.
	if err := stored_events.InsertIncident(ctx, apptest.DatabaseOf(a.H.Gateway), &stored_events.Incident{Incident: x, Time: time.Now(), IP: ip, Status: "blocked", Sources: []decisions.Source{agentSource}}); err != nil {
		t.Fatal(err)
	}
	for _, g := range nodes {
		g := g
		g.H.WaitFor(g.Name+" runs the block", func() bool { return g.Blocked(ip) == x })
	}
	status := func(g *group_of_gateways.GroupNode) string {
		apptest.BehaviourOf(g.H.Gateway).FlushBlocks()
		in, err := stored_events.GetIncident(ctx, apptest.DatabaseOf(g.H.Gateway), x)
		if err != nil {
			t.Fatal(err)
		}
		return in.Status
	}
	// Freigeben on web-2: its exception reaches the others, its lift not yet.
	if code, body := b.H.API("POST", "/incidents/"+x.String()+"/unblock", map[string]any{}); code != 200 {
		t.Fatalf("unblock on web-2: %d %s", code, body)
	}
	for _, g := range []*group_of_gateways.GroupNode{a, c} {
		g := g
		g.H.WaitFor(g.Name+" ended the block by the exception", func() bool { return g.Blocked(ip).IsZero() })
		if got := status(g); got != "blocked" {
			t.Fatalf("%s holds the incident as %s after the exception ended the block: a block that ends without a lift leaves its incident alone", g.Name, got)
		}
		if lifts := recordIDs(t, g, contract.ClassLifts); len(lifts) != 0 {
			t.Fatalf("%s holds the lifts %v before web-2 wrote one", g.Name, lifts)
		}
	}
	ownA, ownC := apptest.DatabaseOf(a.H.Gateway).OwnGen(), apptest.DatabaseOf(c.H.Gateway).OwnGen()
	fail.Store(false)
	for _, g := range []*group_of_gateways.GroupNode{a, c} {
		g := g
		g.H.WaitFor(g.Name+" holds the lift and the incident as unblocked", func() bool { return holds(t, g, contract.ClassLifts, x.String()) && status(g) == "unblocked" })
	}
	if apptest.DatabaseOf(a.H.Gateway).OwnGen() == ownA {
		t.Error("web-1 wrote the incident, and its change is no news of web-1: no node asks it again")
	}
	if got := apptest.DatabaseOf(c.H.Gateway).OwnGen(); got != ownC {
		t.Errorf("web-3 did not write the incident, and marked it as news of its own (%d, was %d)", got, ownC)
	}
}

// A block a person sets by hand while an exception covers its source: on
// its node it runs and is listed, and the gate lets the requests of the
// client pass it while the exception runs, as on a single gateway. The
// other nodes hold its record and do not run it.
func TestBlockSetByHandUnderAnExceptionRunsOnItsNode(t *testing.T) {
	apptest.Parallel(t)
	a, b := group_of_gateways.Pair(t)
	ctx := context.Background()
	a.H.Login()
	group_of_gateways.InService(t, a, b)
	const ip = "198.51.100.77"
	until := time.Now().Add(24 * time.Hour)
	if err := apptest.DatabaseOf(a.H.Gateway).AddException(ctx, store.Exception{IP: ip, Sources: []decisions.Source{decisions.Dashboard}, Expires: until}); err != nil {
		t.Fatal(err)
	}
	apptest.ReleasedClientsOf(a.H.Gateway).Add(netip.MustParseAddr(ip), []decisions.Source{decisions.Dashboard}, until)
	b.H.WaitFor("web-2 took the exception", func() bool {
		return apptest.ReleasedClientsOf(b.H.Gateway).Has(netip.MustParseAddr(ip), decisions.Dashboard, time.Now())
	})
	code, body := a.H.API("POST", "/blocks", map[string]any{"address": ip, "duration_s": 3600, "reason": "test"})
	if code != 200 {
		t.Fatalf("block by hand on web-1: %d %s", code, body)
	}
	var rb struct {
		Incident decisions.Incident `json:"incident"`
	}
	_ = json.Unmarshal(body, &rb)
	b.H.WaitFor("web-2 holds the record of the block", func() bool { return holds(t, b, contract.ClassIncidentBlocks, rb.Incident.String()) })
	time.Sleep(time.Second)
	if got := a.Blocked(ip); got != rb.Incident {
		t.Errorf("web-1 runs %q a second after the block was set by hand, want %q: the answer said it is set", got, rb.Incident)
	}
	if got := b.Blocked(ip); !got.IsZero() {
		t.Errorf("web-2 runs %q for a block whose source the exception covers", got)
	}
	for _, g := range []*group_of_gateways.GroupNode{a, b} {
		if r := g.H.Visit("GET", "/", ip, "", ""); r.StatusCode != 200 {
			t.Errorf("%s answers %d to the client with the exception", g.Name, r.StatusCode)
		}
	}
}

// "Freigeben" works for a block the node holds and does not run, although
// its incident reads unblocked: the group holds the block, that is enough.
func TestFreigebenOfABlockTheNodeHoldsAndDoesNotRun(t *testing.T) {
	apptest.Parallel(t)
	nodes := group_of_gateways.NewGroup(t, "web-1", "web-2", "web-3")
	a, c := nodes[0], nodes[2]
	c.Mode = "observe"
	for _, g := range nodes {
		g.Start(t)
	}
	ctx := context.Background()
	c.H.Login()
	group_of_gateways.InService(t, nodes...)
	const ip = "203.0.113.79"
	x := decisions.IncidentOfRecord("HELD-AAA2")
	a.Block(ip, x, 15*time.Minute)
	c.H.WaitFor("web-3 holds the record of the block and its incident", func() bool {
		_, err := stored_events.GetIncident(ctx, apptest.DatabaseOf(c.H.Gateway), x)
		return err == nil && holds(t, c, contract.ClassIncidentBlocks, x.String()) && apptest.BehaviourOf(c.H.Gateway).BlockHeld(x)
	})
	// The word that the block ended somewhere for a while, which travels
	// with the incident.
	if err := stored_events.MarkUnblocked(store.Foreign(ctx), apptest.DatabaseOf(c.H.Gateway), x, time.Now(), ""); err != nil {
		t.Fatal(err)
	}
	if code, body := c.H.API("POST", "/incidents/"+x.String()+"/unblock", map[string]any{}); code != 200 {
		t.Fatalf("unblock on web-3, which holds the block and does not run it: %d %s", code, body)
	}
	a.H.WaitFor("web-1 ended the block", func() bool { return a.Blocked(ip).IsZero() && holds(t, a, contract.ClassLifts, x.String()) })
}

// "Freigeben" of an incident whose address retention shortened finds the
// client by the record the group holds, on a node that does not run the
// block, and by the block the engine runs, on a node that holds no record
// of it. In both cases the twin of the client is lifted with it, and the
// client at the shortened address is left alone.
func TestFreigebenOfAShortenedIncidentFindsTheHeldAndTheRunningBlock(t *testing.T) {
	apptest.Parallel(t)
	nodes := group_of_gateways.NewGroup(t, "web-1", "web-2", "web-3")
	a, b, c := nodes[0], nodes[1], nodes[2]
	c.Mode = "observe"
	for _, g := range nodes {
		g.Start(t)
	}
	a.H.Login()
	c.H.Login()
	group_of_gateways.InService(t, nodes...)
	const short = "203.0.113.0"
	z := decisions.IncidentOfRecord("SHRT-AAB2")
	a.Block(short, z, 15*time.Minute) // another client, at the shortened address
	// Held and not running: web-3 is in mode observe.
	const ip1 = "203.0.113.81"
	x1, y1 := decisions.IncidentOfRecord("SHRT-AAB3"), decisions.IncidentOfRecord("SHRT-AAB4")
	a.Block(ip1, x1, 15*time.Minute)
	b.Block(ip1, y1, 15*time.Minute)
	c.H.WaitFor("web-3 holds the three blocks and runs none", func() bool {
		return holds(t, c, contract.ClassIncidentBlocks, x1.String(), y1.String(), z.String()) && apptest.BehaviourOf(c.H.Gateway).BlockHeld(x1) && apptest.BehaviourOf(c.H.Gateway).BlockHeld(y1) && c.Blocked(ip1).IsZero()
	})
	c.AgedIncident(t, x1, short, decisions.Dashboard)
	c.Unblock(t, x1, short)
	for _, g := range []*group_of_gateways.GroupNode{a, b} {
		g := g
		g.H.WaitFor(g.Name+" serves the first client again", func() bool {
			return g.Blocked(ip1).IsZero() && holds(t, g, contract.ClassLifts, x1.String(), y1.String())
		})
	}
	// Running and not held: web-1 has not written its block.
	const ip2 = "203.0.113.82"
	x2, y2 := decisions.IncidentOfRecord("SHRT-AAB5"), decisions.IncidentOfRecord("SHRT-AAB6")
	apptest.BehaviourOf(a.H.Gateway).SetGroupBlocksMax(0)
	a.Block(ip2, x2, 15*time.Minute)
	b.Block(ip2, y2, 15*time.Minute)
	a.H.WaitFor("web-1 holds the twin of web-2 and runs its own block", func() bool {
		return slices.Contains(recordIDs(t, a, contract.ClassIncidentBlocks), y2.String()) && apptest.BehaviourOf(a.H.Gateway).BlockHeld(y2) && a.Blocked(ip2) == x2
	})
	a.AgedIncident(t, x2, short, decisions.Dashboard)
	a.Unblock(t, x2, short)
	for _, g := range []*group_of_gateways.GroupNode{a, b} {
		g := g
		g.H.WaitFor(g.Name+" serves the second client again", func() bool {
			return g.Blocked(ip2).IsZero() && slices.Contains(recordIDs(t, g, contract.ClassLifts), y2.String())
		})
	}
	time.Sleep(time.Second)
	for _, g := range []*group_of_gateways.GroupNode{a, b} {
		if got := g.Blocked(short); got != z || slices.Contains(recordIDs(t, g, contract.ClassLifts), z.String()) {
			t.Errorf("%s runs %q for the client at the shortened address and holds the lifts %v, want its block %q and no lift of it", g.Name, got, recordIDs(t, g, contract.ClassLifts), z)
		}
	}
}

// On a single gateway as in a group: an address is the shortened one only
// when retention ran over the incident. "Freigeben" of a fresh incident of
// a client whose address ends in .0, or is the first of its /48, makes the
// exception and the allowlist entry. An incident older than
// retention.raw_ip_days with such an address is shortened: neither is made
// for it, unless a block of the incident names the client; and for a
// client known by an IPv6 /64 no allowlist entry of one address is made.
func TestFreigebenOfAnAddressThatOnlyLooksShortened(t *testing.T) {
	apptest.Parallel(t)
	h := apptest.New(t, apptest.Options{})
	h.Login()
	ctx := context.Background()
	unblock := func(incident decisions.Incident) (entry *string) {
		t.Helper()
		code, body := h.API("POST", "/incidents/"+incident.String()+"/unblock", map[string]any{"allow_ip": true})
		if code != 200 {
			t.Fatalf("unblock of %s: %d %s", incident, code, body)
		}
		var out struct {
			AllowlistEntry *string `json:"allowlist_entry"`
		}
		if err := json.Unmarshal(body, &out); err != nil {
			t.Fatal(err)
		}
		return out.AllowlistEntry
	}
	allowed := func(ip string) bool {
		lvl, _ := apptest.ModuleOf[*allowlist.AllowlistService](h.Gateway).Match(netip.MustParseAddr(ip), time.Now())
		return !lvl.IsZero()
	}
	released := func(ip string) bool {
		return apptest.ReleasedClientsOf(h.Gateway).Running(netip.MustParseAddr(ip), time.Now())
	}
	// Fresh incidents of clients whose whole address looks like a shortened one.
	for _, ip := range []string{"198.51.100.0", "2001:db8:77::"} {
		h.Visit("GET", "/?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E", ip, "", "")
		h.Flush()
		rows, _, err := stored_events.ListEvents(ctx, apptest.DatabaseOf(h.Gateway), stored_events.EventFilter{IP: ip}, 0, 10)
		if err != nil || len(rows) == 0 || rows[0].Incident.IsZero() {
			t.Fatalf("no incident of %s: %v", ip, err)
		}
		if entry := unblock(rows[0].Incident); entry == nil || *entry == "" || !allowed(ip) || !released(ip) {
			t.Errorf("Freigeben of a fresh incident of %s: allowlist entry in the answer %v, allowed %v, exception %v; want all three", ip, entry != nil && *entry != "", allowed(ip), released(ip))
		}
	}
	// An old incident that retention shortened, with no block: nobody is released.
	old := time.Now().Add(-time.Duration(h.Module[storage.Storage]().Retention().RawIPDays+1) * 24 * time.Hour)
	const short = "198.51.101.0"
	if err := stored_events.InsertIncident(ctx, apptest.DatabaseOf(h.Gateway), &stored_events.Incident{Incident: decisions.IncidentOfRecord("K7QM-AAA2"), Time: old, IP: short, Status: "blocked", Sources: []decisions.Source{decisions.Dashboard}}); err != nil {
		t.Fatal(err)
	}
	if entry := unblock(decisions.IncidentOfRecord("K7QM-AAA2")); (entry != nil && *entry != "") || allowed(short) || released(short) {
		t.Errorf("Freigeben of an old incident with a shortened address: entry %v, allowed %v, exception %v; want none, the address is somebody else's", entry, allowed(short), released(short))
	}
	// An old incident whose block runs: the client is the one of the block.
	// IPv4: exception and entry for the client. IPv6: the client is a /64,
	// so the exception alone.
	for _, tc := range []struct {
		client, short, incident string
		entry                   bool
	}{
		{"198.51.102.77", "198.51.102.0", "K7QM-AAA3", true},
		{"2001:db8:88:1::5", "2001:db8:88::", "K7QM-AAA4", false},
	} {
		apptest.BehaviourOf(h.Gateway).Engine.SetAgentBlock(behaviour.NewBlock{Client: netip.MustParseAddr(tc.client), By: decisions.Dashboard, NetClass: netclass.Hosting, Duration: 15 * time.Minute, Time: time.Now()}, decisions.IncidentOfRecord(tc.incident))
		if err := stored_events.InsertIncident(ctx, apptest.DatabaseOf(h.Gateway), &stored_events.Incident{Incident: decisions.IncidentOfRecord(tc.incident), Time: old, IP: tc.short, Status: "blocked", Sources: []decisions.Source{decisions.Dashboard}}); err != nil {
			t.Fatal(err)
		}
		entry := unblock(decisions.IncidentOfRecord(tc.incident))
		got := entry != nil && *entry != ""
		if got != tc.entry || allowed(tc.client) != tc.entry || !released(tc.client) || released(tc.short) && tc.client != tc.short || allowed(tc.short) {
			t.Errorf("Freigeben of an old incident of %s (stored as %s): entry in the answer %v, client allowed %v, exception of the client %v, shortened address allowed %v; want entry %v and the exception",
				tc.client, tc.short, got, allowed(tc.client), released(tc.client), allowed(tc.short), tc.entry)
		}
		if _, runs := apptest.BehaviourOf(h.Gateway).Engine.ActiveBlock(netip.MustParseAddr(tc.client)); runs {
			t.Errorf("the block of %s still runs after Freigeben", tc.client)
		}
	}
}

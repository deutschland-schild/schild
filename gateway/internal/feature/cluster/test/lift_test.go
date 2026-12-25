//go:build !release

package test

import (
	"context"
	"encoding/json"
	"fmt"
	"math/rand"
	"sync"
	"testing"
	"time"

	contract "github.com/deutschland-schild/schild/contract/cluster"
	"github.com/deutschland-schild/schild/contract/decisions"
	"github.com/deutschland-schild/schild/gateway/internal/apptest"
	"github.com/deutschland-schild/schild/gateway/internal/apptest/group_of_gateways"
	"github.com/deutschland-schild/schild/gateway/internal/feature/cluster/impl/mesh"
	"github.com/deutschland-schild/schild/gateway/internal/feature/events/stored_events"
)

// trio: three gateways in one group, set up by their configuration.
func trio(t *testing.T) []*group_of_gateways.GroupNode {
	t.Helper()
	nodes := group_of_gateways.NewGroup(t, "web-1", "web-2", "web-3")
	for _, g := range nodes {
		g.Start(t)
	}
	return nodes
}

// liveBlocks are the block records of the group a node holds that are not
// lifted: what a node applies at its start.
func liveBlocks(t *testing.T, g *group_of_gateways.GroupNode) []string {
	t.Helper()
	return recordIDs(t, g, contract.ClassIncidentBlocks)
}

// A block set on one node and lifted on another a moment later ends for the
// cluster: no node lists it and no node holds a live record of it (finding
// N1 of the second lab measurement: 116 of 1 600 such blocks stayed listed
// on every node and could not be lifted again).
func TestBlockLiftedOnAnotherNodeAMomentLaterEndsForTheCluster(t *testing.T) {
	apptest.Parallel(t)
	nodes := trio(t)
	for _, g := range nodes {
		g.H.Login()
	}
	for _, g := range nodes {
		g := g
		g.H.WaitFor(g.Name+" is in step", func() bool { return group_of_gateways.ClusterOf(g.H.Gateway).InService() })
	}
	const n = 120
	rng := rand.New(rand.NewSource(27))
	type pairing struct {
		set, lift int
		pause     time.Duration
		ip        string
	}
	var plan []pairing
	for i := 0; i < n; i++ {
		s := rng.Intn(3)
		l := (s + 1 + rng.Intn(2)) % 3
		plan = append(plan, pairing{s, l, time.Duration(200+rng.Intn(800)) * time.Millisecond, fmt.Sprintf("198.51.100.%d", i+1)})
	}
	var wg sync.WaitGroup
	var mu sync.Mutex
	var failed []string
	sem := make(chan struct{}, 12)
	for _, p := range plan {
		p := p
		wg.Add(1)
		go func() {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			code, body := nodes[p.set].H.API("POST", "/blocks", map[string]any{"address": p.ip, "duration_s": 604800, "reason": "test"})
			if code != 200 {
				mu.Lock()
				failed = append(failed, fmt.Sprintf("block %s: %d %s", p.ip, code, body))
				mu.Unlock()
				return
			}
			var rb struct {
				Incident decisions.Incident `json:"incident"`
			}
			_ = json.Unmarshal(body, &rb)
			time.Sleep(p.pause)
			// Long for a busy CI machine: the incident has to arrive on the
			// node that lifts, and what the test is about is the end.
			deadline := time.Now().Add(45 * time.Second)
			for {
				code, body = nodes[p.lift].H.API("POST", "/incidents/"+rb.Incident.String()+"/unblock", map[string]any{})
				if code == 200 || time.Now().After(deadline) {
					break
				}
				time.Sleep(50 * time.Millisecond)
			}
			if code != 200 {
				mu.Lock()
				failed = append(failed, fmt.Sprintf("unblock %s on %s: %d %s", p.ip, nodes[p.lift].Name, code, body))
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	if len(failed) > 0 {
		t.Fatalf("%d calls failed, first: %s", len(failed), failed[0])
	}
	// The last lifts are on their way: each is written with the next round of
	// its node and applied by the two others, record after record. On a busy
	// machine under the race detector that took up to 13 s where an idle one
	// needs half a second, so the test waits for the end and not for a fixed
	// time. Then it looks once more a moment later: a block that ended must
	// not come back.
	for _, g := range nodes {
		g := g
		g.H.WaitFor(g.Name+" ended every block and holds no live block record", func() bool {
			return len(apptest.BehaviourOf(g.H.Gateway).Engine.RunningBlocks()) == 0 && len(liveBlocks(t, g)) == 0
		})
	}
	time.Sleep(2 * time.Second)
	for _, g := range nodes {
		if run := apptest.BehaviourOf(g.H.Gateway).Engine.RunningBlocks(); len(run) != 0 {
			t.Errorf("%s still lists %d of %d lifted blocks, first %s (incident %s)", g.Name, len(run), n, run[0].Key.Addr(), run[0].Incident)
		}
		if live := liveBlocks(t, g); len(live) != 0 {
			t.Errorf("%s holds %d live block records of %d lifted blocks, first %s", g.Name, len(live), n, live[0])
		}
	}
}

// The status of an incident keeps no block from running. A node that holds
// the incident of a block as unblocked runs the block all the same: that
// status also comes from the end of a block by the allowlist of the node
// that decided it, travels with the incident and arrives before or after
// the record, so a rule on it made the nodes of a group enforce different
// blocks with equal hashes. What ends a block is its lift. (Until ADR-0010 a
// node that held such an incident wrote the tombstone itself at its start.)
func TestBlockRunsWhateverTheStatusOfItsIncident(t *testing.T) {
	apptest.Parallel(t)
	a, b := group_of_gateways.Pair(t)
	const ip = "203.0.113.230"
	incident := decisions.IncidentOfRecord("K7QM-STAY")
	a.Block(ip, incident, 15*time.Minute)
	b.H.WaitFor("web-2 holds the block", func() bool { return b.Blocked(ip) == incident })
	b.H.WaitFor("web-2 holds the incident of the block, as unblocked", func() bool {
		return stored_events.MarkUnblocked(context.Background(), apptest.DatabaseOf(b.H.Gateway), incident, time.Now(), "") == nil
	})
	if err := b.H.Stop(); err != nil {
		t.Fatal(err)
	}
	b.Start(t)
	b.H.WaitFor("web-2 runs the block again after its start", func() bool { return b.Blocked(ip) == incident })
	time.Sleep(time.Second)
	for _, g := range []*group_of_gateways.GroupNode{a, b} {
		if got := g.Blocked(ip); got != incident {
			t.Errorf("%s runs %q, want the block nobody lifted", g.Name, got)
		}
		if lifts := recordIDs(t, g, contract.ClassLifts); len(lifts) != 0 {
			t.Errorf("%s holds lifts %v, and nobody released", g.Name, lifts)
		}
		if live := liveBlocks(t, g); len(live) != 1 {
			t.Errorf("%s holds the block records %v, want the one block", g.Name, live)
		}
	}
}

// Released before the record came: a node that holds only the incident of
// a block (it travels with the events of its node) releases it in the
// dashboard. The lift ends the block on the node that decided it, and when
// the record of the block arrives after the lift, the block runs nowhere.
func TestReleaseBeforeTheRecordCameKeepsTheBlockFromRunning(t *testing.T) {
	apptest.Parallel(t)
	a, b := group_of_gateways.Pair(t)
	b.H.Login()
	group_of_gateways.InService(t, a, b)
	const ip = "203.0.113.231"
	incident := decisions.IncidentOfRecord("K7QM-SXXN")
	// web-1 decides the block and has not written its record yet.
	apptest.BehaviourOf(a.H.Gateway).SetGroupBlocksMax(0)
	a.Block(ip, incident, 15*time.Minute)
	time.Sleep(600 * time.Millisecond)
	if ids := liveBlocks(t, b); len(ids) != 0 || !b.Blocked(ip).IsZero() {
		t.Fatalf("web-2 holds %v and runs %q before the record was written", ids, b.Blocked(ip))
	}
	b.Unblock(t, incident, ip)
	a.H.WaitFor("web-1 ended its block by the lift of web-2", func() bool { return a.Blocked(ip).IsZero() && holds(t, a, contract.ClassLifts, incident.String()) })
	// The record of the block arrives after the lift.
	if err := a.H.Stop(); err != nil {
		t.Fatal(err)
	}
	a.WriteStopped(t, nil, func(n *mesh.Node) {
		until := blockUntil()
		if _, err := n.Publish(contract.ClassIncidentBlocks, incident.String(), writtenBlock(ip, "web-1", until), false, until); err != nil {
			t.Fatal(err)
		}
	})
	a.Start(t)
	group_of_gateways.InService(t, a, b)
	time.Sleep(1500 * time.Millisecond)
	for _, g := range []*group_of_gateways.GroupNode{a, b} {
		if got := g.Blocked(ip); !got.IsZero() {
			t.Errorf("%s runs %q: the record that came after the release started the block", g.Name, got)
		}
		if live := liveBlocks(t, g); len(live) != 0 {
			t.Errorf("%s stored the block records %v although it holds the lift", g.Name, live)
		}
	}
}

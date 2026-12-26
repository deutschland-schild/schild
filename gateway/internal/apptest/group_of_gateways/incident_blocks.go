//go:build !release

package group_of_gateways

import (
	"context"
	"net/netip"
	"testing"
	"time"

	"github.com/deutschland-schild/schild/contract/decisions"
	"github.com/deutschland-schild/schild/gateway/feature/cluster/clustertest"
	"github.com/deutschland-schild/schild/gateway/feature/events/stored_events"
	"github.com/deutschland-schild/schild/gateway/feature/storage/store"
	"github.com/deutschland-schild/schild/gateway/internal/apptest"
)

// release releases an address in the dashboard of a node.
func (g *GroupNode) Release(t *testing.T, ip string) {
	t.Helper()
	if code, body := g.H.API("POST", "/behaviour/release", map[string]any{"ip": ip}); code != 200 {
		t.Fatalf("release of %s on %s: %d %s", ip, g.Name, code, body)
	}
}

// unblock unblocks an incident in the dashboard of a node. The incident of
// a block travels with the events of its node; the blocks of these tests
// are set in the engine and have none, so the node gets one here.
func (g *GroupNode) Unblock(t *testing.T, incident decisions.Incident, ip string) {
	t.Helper()
	g.UnblockOf(t, incident, ip, decisions.Dashboard)
}

// unblockOf is unblock for an incident of a block of the source.
func (g *GroupNode) UnblockOf(t *testing.T, incident decisions.Incident, ip string, source decisions.Source) {
	t.Helper()
	ctx := context.Background()
	if err := stored_events.InsertIncident(store.Foreign(ctx), apptest.DatabaseOf(g.H.Gateway), &stored_events.Incident{Incident: incident, Time: time.Now(), IP: ip, Status: "blocked", Sources: []decisions.Source{source}}); err != nil {
		t.Fatal(err)
	}
	if code, body := g.H.API("POST", "/incidents/"+incident.String()+"/unblock", map[string]any{}); code != 200 {
		t.Fatalf("unblock of %s on %s: %d %s", incident, g.Name, code, body)
	}
}

// agentLift lifts one incident through the agent API of a node. As for
// unblock, the node gets the incident the events of its node would bring.
func (g *GroupNode) AgentLift(t *testing.T, incident decisions.Incident, ip string) {
	t.Helper()
	ctx := context.Background()
	if err := stored_events.InsertIncident(store.Foreign(ctx), apptest.DatabaseOf(g.H.Gateway), &stored_events.Incident{Incident: incident, Time: time.Now(), IP: ip, Status: "blocked", Sources: []decisions.Source{decisions.Dashboard}}); err != nil {
		t.Fatal(err)
	}
	if w := g.AgentCall(t, "POST", "/agent/v0/incidents/"+incident.String()+"/lift", `{"reason":"false alarm"}`); w.Code != 200 {
		t.Fatalf("lift of %s by an agent on %s: %d %s", incident, g.Name, w.Code, w.Body)
	}
}

// writeStopped writes into the store of a node that is stopped, with the
// node's key and the clock now (nil: the clock of the machine).
func (g *GroupNode) WriteStopped(t *testing.T, now func() time.Time, f func(n *clustertest.MeshNode)) {
	t.Helper()
	n, err := clustertest.OpenMeshNode(clustertest.MeshNodeOptions{Dir: g.ClusterDir(), Listen: g.Addr, Now: now})
	if err != nil {
		t.Fatal(err)
	}
	defer n.Close()
	f(n)
}

// blockAnew blocks a client under a new incident on a node whose block
// table dropped its block. The node starts the dropped block again from its
// record with its next round, so the new decision has to come first.
func (g *GroupNode) BlockAnew(t *testing.T, ip string, incident decisions.Incident, d time.Duration) {
	t.Helper()
	addr := netip.MustParseAddr(ip)
	for try := 0; try < 50; try++ {
		apptest.BehaviourOf(g.H.Gateway).Engine.EvictBlock(addr)
		g.Block(ip, incident, d)
		if g.Blocked(ip) == incident {
			return
		}
	}
	t.Fatalf("%s: the block %s did not start before the dropped one came back", g.Name, incident)
}

func InService(t *testing.T, nodes ...*GroupNode) {
	t.Helper()
	for _, g := range nodes {
		g := g
		g.H.WaitFor(g.Name+" is in step", func() bool { return ClusterOf(g.H.Gateway).InService() })
	}
}

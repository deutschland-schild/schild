//go:build !release

package test

import (
	"context"
	"testing"
	"time"

	"github.com/deutschland-schild/schild/contract/decisions"
	"github.com/deutschland-schild/schild/gateway/internal/apptest"
	"github.com/deutschland-schild/schild/gateway/internal/apptest/group_of_gateways"
	"github.com/deutschland-schild/schild/gateway/internal/feature/storage/store"
)

// An idle node of a group does not read its shared values and does not
// hash its state again and again: both work when something changed, and
// once per safety interval otherwise.
func TestIdleNodeLeavesItsSharedStateAlone(t *testing.T) {
	// Not parallel: the test counts the work of an idle node in a window of real time.
	a, b := group_of_gateways.Pair(t)
	a.H.WaitFor("both nodes are in service", func() bool {
		return group_of_gateways.ClusterOf(a.H.Gateway).InService() && group_of_gateways.ClusterOf(b.H.Gateway).InService()
	})
	// The first sync, its writes and what follows them have to be through.
	// That took 8 s on most machines and longer under the race detector in
	// CI, where a node was then counted while it still worked. So the test
	// waits until neither node worked for 4 s.
	work := func() int64 {
		return group_of_gateways.StateOf(a.H).SharedRounds() + group_of_gateways.StateOf(a.H).StateHashesComputed() + group_of_gateways.StateOf(b.H).SharedRounds() + group_of_gateways.StateOf(b.H).StateHashesComputed()
	}
	time.Sleep(8 * time.Second)
	last, since := work(), time.Now()
	a.H.WaitFor("both nodes are idle", func() bool {
		if w := work(); w != last {
			last, since = w, time.Now()
		}
		return time.Since(since) >= 4*time.Second
	})
	// One window for both nodes. It is 30 s, not 12 s as it was: in 12 s
	// the hash every 5 s that this test is to rule out made two or three
	// hashes, and a node that hashed three times after a write of one of
	// its other loops failed the bound of two by chance. In 30 s four looks
	// a second would be 120 rounds and a hash every 5 s six hashes; the
	// safety interval of 15 s gives two rounds, and each may be followed by
	// a hash, as may a write of another loop of the node into its store.
	const idle = 30 * time.Second
	nodes := []*group_of_gateways.GroupNode{a, b}
	var r0, h0 [2]int64
	for i, g := range nodes {
		r0[i], h0[i] = group_of_gateways.StateOf(g.H).SharedRounds(), group_of_gateways.StateOf(g.H).StateHashesComputed()
	}
	time.Sleep(idle)
	for i, g := range nodes {
		rounds, hashes := group_of_gateways.StateOf(g.H).SharedRounds()-r0[i], group_of_gateways.StateOf(g.H).StateHashesComputed()-h0[i]
		t.Logf("%s idle for %s: %d rounds of the shared things, %d hashes", g.Name, idle, rounds, hashes)
		if rounds > 8 {
			t.Errorf("%s: the loop of the shared things worked %d times in %s of idling", g.Name, rounds, idle)
		}
		if hashes > 4 {
			t.Errorf("%s: the state was hashed %d times in %s of idling", g.Name, hashes, idle)
		}
	}
}

// A change made on a node still leaves within about a quarter of a second,
// and the loop still sees what a command on the host writes into the same
// database (schild token): the look is the change counter of the file,
// which moves with a commit of any process.
func TestChangeAndCommandLineWriteStillLeaveQuickly(t *testing.T) {
	// Not parallel: the test has an upper bound for how long a change takes.
	a, b := group_of_gateways.Pair(t)
	a.H.WaitFor("both nodes are in service", func() bool {
		return group_of_gateways.ClusterOf(a.H.Gateway).InService() && group_of_gateways.ClusterOf(b.H.Gateway).InService()
	})
	time.Sleep(3 * time.Second)
	ctx := context.Background()

	// A setting stored by this process.
	start := time.Now()
	if err := apptest.DatabaseOf(a.H.Gateway).Put(ctx, "some_feature_v1", []byte(`{"on":true}`)); err != nil {
		t.Fatal(err)
	}
	b.H.WaitFor("web-2 holds the value web-1 stored", func() bool {
		v, err := apptest.DatabaseOf(b.H.Gateway).Get(ctx, "some_feature_v1")
		return err == nil && string(v) == `{"on":true}`
	})
	t.Logf("a change of this process reached the other node after %s", time.Since(start))
	if d := time.Since(start); d > 2*time.Second {
		t.Errorf("a change took %s to reach the other node", d)
	}

	// The same through another handle on the file, as a command on the host
	// has it: this process is told nothing.
	cli, err := store.Open(apptest.DatabaseOf(a.H.Gateway).Path())
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()
	start = time.Now()
	if err := cli.Put(ctx, "some_feature_v1", []byte(`{"on":false}`)); err != nil {
		t.Fatal(err)
	}
	b.H.WaitFor("web-2 holds what the command line wrote on web-1", func() bool {
		v, err := apptest.DatabaseOf(b.H.Gateway).Get(ctx, "some_feature_v1")
		return err == nil && string(v) == `{"on":false}`
	})
	t.Logf("a write of the command line reached the other node after %s", time.Since(start))
	if d := time.Since(start); d > 2*time.Second {
		t.Errorf("a write of the command line took %s to reach the other node", d)
	}
}

// A hashed block that ends changes the state without a write: the hashes
// are computed again when it comes near its end, so two nodes never
// disagree for longer than a look.
func TestStateIsHashedAgainWhenABlockNearsItsEnd(t *testing.T) {
	apptest.Parallel(t)
	a, b := group_of_gateways.Pair(t)
	a.H.WaitFor("both nodes are in service", func() bool {
		return group_of_gateways.ClusterOf(a.H.Gateway).InService() && group_of_gateways.ClusterOf(b.H.Gateway).InService()
	})
	a.Block("203.0.113.77", decisions.IncidentOfRecord("S-ENDS-SOON"), 14*time.Second)
	b.H.WaitFor("web-2 holds the block", func() bool { return b.Blocked("203.0.113.77") == decisions.IncidentOfRecord("S-ENDS-SOON") })
	with := func(g *group_of_gateways.GroupNode) string {
		return group_of_gateways.StateOf(g.H).StateHashes()["blocks"]
	}
	a.H.WaitFor("both hash the block", func() bool { return with(a) != "" && with(a) == with(b) })
	held := with(a)
	// Within its last five seconds the block leaves the hash on both.
	a.H.WaitFor("the hash of both moved when the block neared its end", func() bool { return with(a) != held && with(a) == with(b) })
}

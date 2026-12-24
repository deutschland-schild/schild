package impl

import (
	"log/slog"
	"net/netip"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/deutschland-schild/schild/contract/cluster"
	"github.com/deutschland-schild/schild/contract/config"
	"github.com/deutschland-schild/schild/contract/websites"
	"github.com/deutschland-schild/schild/gateway/internal/apptest/test_config"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/core/sites"
	"github.com/deutschland-schild/schild/gateway/internal/feature/behaviour"
	behaviourconfig "github.com/deutschland-schild/schild/gateway/internal/feature/behaviour/config"
	"github.com/deutschland-schild/schild/gateway/internal/feature/behaviour/impl/behaviour_engine"
	"github.com/deutschland-schild/schild/gateway/internal/feature/storage/store"
)

// testCore is what a gateway gives the module, and the database of its storage.
type testCore struct {
	modules.SchildCore
	Store *store.Store
}

// newCore is a gateway without anything the test does not set.
func newCore(t *testing.T) testCore {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "schild.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return testCore{Store: st, SchildCore: modules.SchildCore{Log: slog.New(slog.DiscardHandler), Config: func() *config.Site { return &config.Site{} }}}
}

func defaultSettings() (c behaviourconfig.BehaviourConfig) {
	c.SetDefaults()
	return c
}

// Each loop is missed late: without the writer the request that starts a block
// waits for the disk, without the sweep the counters of clients that left stay.
// Every loop ends with the config, or an old one works on the state for ever.
func TestLoopsOfAConfig(t *testing.T) {
	for inGroup, want := range map[bool][]string{
		false: {"behaviour-blocks", "behaviour-sweep"},
		true:  {"behaviour-blocks", "behaviour-sweep", "cluster-blocks"},
	} {
		core := newCore(t)
		core.InGroup = inGroup
		m := NewBehaviourService(defaultSettings(), core.SchildCore, NewBehaviourState(core.SchildCore))
		if err := test_config.Load(t, m, test_config.Storage(core.Store)); err != nil {
			t.Fatal(err)
		}
		if running := m.loops.Running(); len(running) != 0 {
			t.Errorf("loops of a config that may be refused: %v", running)
		}
		m.Start()
		if running := m.loops.Running(); !slices.Equal(running, want) {
			t.Errorf("in a group %v: loops %v, want %v", inGroup, running, want)
		}
		m.Stop()
		if running := m.loops.Running(); len(running) != 0 {
			t.Errorf("in a group %v: loops after the stop: %v", inGroup, running)
		}
	}
}

// The nodes of a group compare what they counted by these hashes.
func TestNodesOfAGroupHashAlike(t *testing.T) {
	hash := func(key byte) uint64 {
		core := newCore(t)
		core.GroupHashKey = &[16]byte{key}
		NewBehaviourState(core.SchildCore)
		return behaviour_engine.HashUser("admin")
	}
	if a, other, again := hash(1), hash(2), hash(1); a != again || a == other {
		t.Errorf("hashes of a name: %x and %x in one group, %x in another", a, again, other)
	}
}

// An invented Host header gets no table of its own.
func TestOnlyWebsitesAreCounted(t *testing.T) {
	core := newCore(t)
	core.Sites = sites.NewRegistry(sites.NewView(websites.Input{Mode: websites.ModeProxy, SiteHosts: []string{"shop.example"}}))
	known := NewBehaviourState(core.SchildCore).engine.KnownHost
	if !known("shop.example") || known("invented.example") {
		t.Errorf("known: the website %v, an invented host %v", known("shop.example"), known("invented.example"))
	}
}

type nobody struct{}

func (nobody) Has(netip.Addr, string, time.Time) bool { return false }
func (nobody) Any() bool                              { return false }

// An erasure on another node ends the block here, also one this node has no
// record of.
func TestErasureOfTheGroupEndsTheBlock(t *testing.T) {
	core := newCore(t)
	core.ForBehaviour.Released = nobody{}
	m := NewBehaviourService(defaultSettings(), core.SchildCore, NewBehaviourState(core.SchildCore))
	if err := test_config.Load(t, m, test_config.Storage(core.Store)); err != nil {
		t.Fatal(err)
	}
	ip, now := netip.MustParseAddr("203.0.113.7"), time.Now()
	if !m.Engine.ApplyBlock(behaviour.Block{Key: behaviour.BlockKey(ip), Scenario: behaviour.BlockByHand, NetClass: "hosting", Level: 1, Since: now, Until: now.Add(time.Hour), Duration: time.Hour, Incident: "AAAA-BBBB"}) {
		t.Fatal("not blocked")
	}
	m.TakeErasure(ip, &cluster.Record{HLC: cluster.HLCOf(now.Add(time.Second)), Expires: now.Add(time.Hour).UTC().Format(time.RFC3339)})
	if b, ok := m.RunningFor(ip); ok {
		t.Errorf("the block still runs: %+v", b)
	}
}

// A list that cannot be read is not an empty one: the block added next would
// replace all others.
func TestUnreadableWebsiteBlocksAreAnError(t *testing.T) {
	core := newCore(t)
	if list, err := storedWebsiteBlocks(t.Context(), core.Store); err != nil || len(list) != 0 {
		t.Fatalf("nothing stored: %v %v", list, err)
	}
	if err := core.Store.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := storedWebsiteBlocks(t.Context(), core.Store); err == nil {
		t.Error("a database that cannot be read gives an empty list")
	}
}

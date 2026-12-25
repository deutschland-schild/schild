package core

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/deutschland-schild/schild/contract/decisions"
	"github.com/deutschland-schild/schild/contract/firewall"
	"github.com/deutschland-schild/schild/gateway/internal/apptest/test_config"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	agent_config "github.com/deutschland-schild/schild/gateway/internal/feature/agentapi/config"
	agentapi "github.com/deutschland-schild/schild/gateway/internal/feature/agentapi/impl"
	allowlist_contract "github.com/deutschland-schild/schild/gateway/internal/feature/allowlist"
	allowlist_config "github.com/deutschland-schild/schild/gateway/internal/feature/allowlist/config"
	allowlist "github.com/deutschland-schild/schild/gateway/internal/feature/allowlist/impl"
	"github.com/deutschland-schild/schild/gateway/internal/feature/behaviour"
	behaviourconfig "github.com/deutschland-schild/schild/gateway/internal/feature/behaviour/config"
	"github.com/deutschland-schild/schild/gateway/internal/feature/behaviour/impl/behaviour_engine"
	"github.com/deutschland-schild/schild/gateway/internal/feature/storage/store"
	"github.com/deutschland-schild/schild/gateway/internal/lib/clientip"
)

// TestFirewallBlocksLeaveOutOwnAndCapByPriority verifies firewall block filtering and capping (FEAT-10).
func TestFirewallBlocksLeaveOutOwnAndCapByPriority(t *testing.T) {
	now := time.Date(2026, 11, 20, 12, 0, 0, 0, time.UTC)
	eng := behaviour_engine.NewEmptyEngine(behaviour_engine.Config{Behaviour: behaviourconfig.BehaviourConfig{}})
	eng.Now = func() time.Time { return now }

	res, err := clientip.New([]string{"198.51.100.2/32"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	al := allowlist.NewAllowlistState()
	al.ReplaceEntries([]store.AllowEntry{
		{ID: "allow-1", CIDR: "198.51.100.3/32", Level: allowlist_contract.AllowNoBlock},
		// One address inside an IPv6 /64: the block of the /64 would drop it.
		{ID: "allow-2", CIDR: "2001:db8:1:2::5/128", Level: allowlist_contract.AllowNoBlock},
	})

	gw := new(Gateway)
	set := &moduleSet{running: modules.BuiltModules{hotPathBehindProxy{proxies: res}, allowlist.NewAllowlistService(allowlist_config.AllowlistConfig{}, modules.SchildCore{}, al), engineBlocks{e: eng}, test_config.Storage(nil)}}
	if err := set.connect(); err != nil {
		t.Fatal(err)
	}
	gw.modules.Store(set)
	api := agentapi.NewAgentAPIService(agent_config.AgentAPIConfig{}, gw.core(), new(agentapi.AgentAPIState))
	if err := api.Connect(set.running); err != nil {
		t.Fatal(err)
	}

	addBlock := func(ip string, dur time.Duration, inc string) {
		eng.SetAgentBlock(behaviour.NewBlock{Client: netip.MustParseAddr(ip),
			By:       decisions.Dashboard,
			NetClass: "hosting",
			Duration: dur,
			Time:     now}, decisions.IncidentOfRecord(inc))
	}

	// A trusted proxy, an allowlisted address and the /64 of an allowlisted
	// address never go to the firewall; the /64 next to it does.
	addBlock("198.51.100.2", 15*time.Minute, "inc-proxy")
	addBlock("198.51.100.3", 15*time.Minute, "inc-allow")
	addBlock("2001:db8:1:2::99", 15*time.Minute, "inc-allow-64")
	addBlock("2001:db8:1:3::99", 15*time.Minute, "inc-v6")
	addBlock("203.0.113.1", 15*time.Minute, "inc-short")

	got := api.Firewall.Blocks()
	var clients []string
	for _, b := range got {
		clients = append(clients, b.Client)
	}
	if want := []string{"2001:db8:1:3::/64", "203.0.113.1"}; !slices.Equal(clients, want) {
		t.Fatalf("clients %v, want %v", clients, want)
	}

	// Above firewall.MaxBlocks the blocks ending last are left out (FEAT-10, the
	// agent API says so), and two calls cut at the same place.
	for i := 0; i < firewall.MaxBlocks+5; i++ {
		addBlock(fmt.Sprintf("198.18.%d.%d", i/250, i%250+1), 7*24*time.Hour, "inc-long")
	}
	got = api.Firewall.Blocks()
	if len(got) != firewall.MaxBlocks {
		t.Fatalf("got %d blocks, want %d", len(got), firewall.MaxBlocks)
	}
	short := 0
	for _, b := range got {
		if b.Client == "198.51.100.2" || b.Client == "198.51.100.3" || b.Client == "2001:db8:1:2::/64" {
			t.Fatalf("own address %s in the blocks for the firewall", b.Client)
		}
		if b.Client == "203.0.113.1" || b.Client == "2001:db8:1:3::/64" {
			short++
		}
	}
	if short != 2 {
		t.Fatalf("%d of the 2 blocks ending first are in the cut, want both", short)
	}
	if !slices.IsSortedFunc(got, func(x, y firewall.Block) int { return strings.Compare(x.Client, y.Client) }) {
		t.Fatal("blocks are not sorted by client")
	}
	if again := api.Firewall.Blocks(); firewall.Revision(again) != firewall.Revision(got) {
		t.Fatal("the cut differs between two calls: the revision would never settle")
	}
}

// hotPathBehindProxy is the module schild.hot_path as far as the firewall asks it.
type hotPathBehindProxy struct {
	hotPathStub
	proxies *clientip.Resolver
}

func (h hotPathBehindProxy) GatewayAddresses() func(netip.Prefix) bool {
	return h.proxies.TrustedOverlaps
}

// engineBlocks is the module schild.behaviour as far as the firewall asks it.
type engineBlocks struct {
	behaviour.Blocks
	e *behaviour_engine.Engine
}

func (engineBlocks) StartSlot() modules.StartSlot { return modules.StartSlotFeatures }
func (engineBlocks) StopSlot() modules.StopSlot   { return modules.StopSlotFeatures }
func (engineBlocks) Start()                       {}
func (engineBlocks) Stop()                        {}

func (b engineBlocks) Running() []behaviour.Block { return b.e.RunningBlocks() }

package behaviour

import (
	"context"
	"net/netip"
	"strings"
	"time"

	"github.com/deutschland-schild/schild/contract/events"
)

// Block is a block of a client that runs.
type Block struct {
	// Key is the client: an IPv4 address or an IPv6 /64.
	Key netip.Prefix
	// Scenario is the scenario that set it, or BlockByAgent with the id of the
	// token, or BlockByHand.
	Scenario     string
	Since, Until time.Time
	// Level is the step of the ladder, NetClass the kind of network whose ladder
	// it is, Duration the length of the whole block.
	Level    int
	NetClass string
	Duration time.Duration
	Incident string
	EventID  string
	// Persisted: it is kept over a restart.
	Persisted bool
	// Taken: another gateway of the group decided it.
	Taken bool
	// Node is the gateway of the group that decided it as the group knows it, ""
	// without a group; OnThisNode: it is this one. Blocks.Running fills them.
	Node       string
	OnThisNode bool
}

// The Scenario of a block no scenario set.
const (
	BlockByAgent = "agent:" // and the id of its token
	BlockByHand  = "dashboard"
)

// Source is the block as a source of a decision.
func (b Block) Source() string { return BlockSource(b.Scenario) }

// BlockSource is Block.Source for the scenario of a block.
func BlockSource(scenario string) string {
	if BlockIsManual(scenario) {
		return scenario
	}
	return "behaviour:" + scenario
}

// BlockIsManual: a person or an agent set the block, not a scenario.
func BlockIsManual(scenario string) bool {
	return strings.HasPrefix(scenario, BlockByAgent) || scenario == BlockByHand
}

// Blocks are the blocks of clients as the dashboard and the agent API see and
// change them. On a gateway of a group every change is one for the group.
//
// The calls that end blocks take a function that stores the decision (audit
// entry, lifts for the group) and run it while no other block of the client can
// start, so that the store and the running blocks say the same. Its error is
// theirs, and the blocks stay then.
type Blocks interface {
	// Running returns every block that runs here, newest first.
	Running() []Block
	RunningFor(client netip.Addr) (Block, bool)
	// Kept returns the blocks that schild.db keeps over a restart, those that end first in
	// front. One that is over stays among them until the next clean-up.
	Kept(ctx context.Context) ([]events.ActiveBlock, error)
	// Set starts a block with a new incident number. created is false when one
	// of the client runs already: b is that one then, and it stays as it is.
	Set(q NewBlock) (b Block, created bool)
	// OfIncident returns the client of a block, invalid when none is known. live:
	// it runs here or the group holds it.
	OfIncident(incident string) (client netip.Addr, live bool)
	// Lift ends one block. lifted: it ran here or the group held it. store may be
	// nil when the lift is stored already.
	Lift(incident string, store func() error) (lifted bool, err error)
	// LiftWithOthers runs store with the incidents of all blocks of the client
	// that has the block of incident, and ends the others; the one named ends
	// with Lift. address is the one stored with the incident, "" for none.
	LiftWithOthers(incident, address string, store func(incidents []string) error) error
	// Release ends all blocks of a client and forgets what was counted against
	// it. store gets the incidents; ended is the number that ran here. The
	// client is released even when store fails.
	Release(client netip.Addr, store func(ended int, incidents []string) error) error
	// Erase forgets the client (Art. 17 GDPR). store gets the incidents the group
	// has to lift.
	Erase(client netip.Addr, store func(incidents []string) error) error
}

// EndsBlocks is the same module for the allowlist: an address that becomes an
// own one must not stay blocked.
type EndsBlocks interface {
	// EndBlocksOf ends the running blocks of the clients own is true for.
	EndBlocksOf(own func(netip.Addr) bool)
}

// NewBlock is a block a person or an agent sets.
type NewBlock struct {
	Client netip.Addr
	// By is BlockByHand or BlockByAgent with the id of the token.
	By       string
	NetClass string
	Duration time.Duration
	EventID  string
	Time     time.Time
}

// BlockKey is the client addr belongs to (Block.Key), invalid for an invalid
// address.
func BlockKey(addr netip.Addr) netip.Prefix {
	addr = addr.Unmap()
	if !addr.IsValid() {
		return netip.Prefix{}
	}
	if addr.Is4() {
		return netip.PrefixFrom(addr, 32)
	}
	p, _ := addr.WithZone("").Prefix(64)
	return p
}

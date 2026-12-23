package impl

import (
	"net/netip"
	"sync/atomic"

	cc "github.com/deutschland-schild/schild/contract/crawlers"
	"github.com/deutschland-schild/schild/gateway/internal/feature/bots"
	"github.com/deutschland-schild/schild/gateway/internal/feature/crawlers"
)

// CompiledPolicy is the policy of one website, made for the gate: the check of a request
// reads one byte, takes no lock and allocates nothing.
type CompiledPolicy struct {
	// instantiated
	ruleOfBot           []uint8 // by bot id: ruleNone, ruleBot or ruleCategory
	blocksImpersonators bool
	hasPublishedRanges  []bool // by bot id: only a bot with ranges can be impersonated
	botCatalogue        bots.BotMatcher

	// state
	counts *outcomeCounts
}

// outcomeCounts are the outcomes of the rules of one website by bot. They outlive a
// change of the policy.
type outcomeCounts struct {
	ofBot [][outcomeKinds]atomic.Uint64 // by bot id
}

// BotOutcomeCounts is what the rules did with one bot.
type BotOutcomeCounts struct {
	Bot        uint16
	Blocked    uint64
	WouldBlock uint64
}

// The rules of a CompiledPolicy.
const (
	ruleNone uint8 = iota
	ruleBot
	ruleCategory
	ruleImpersonator
)

// The outcomes that are counted.
const (
	outcomeBlocked = iota
	outcomeWouldBlock
	outcomeKinds
)

// ruleSources name the rules in the sources of a decision. The slices are fixed, so a hit
// does not allocate.
var ruleSources = [...][]string{
	ruleNone:         nil,
	ruleBot:          {"crawler:bot"},
	ruleCategory:     {"crawler:category"},
	ruleImpersonator: {"crawler:impersonator"},
}

// compilePolicy returns nil when the policy blocks nothing.
func compilePolicy(policy cc.Policy, botCatalogue bots.Bots) *CompiledPolicy {
	if !policy.Blocks() {
		return nil
	}
	numBots := botCatalogue.NumBots()
	compiled := &CompiledPolicy{ruleOfBot: make([]uint8, numBots+1), hasPublishedRanges: make([]bool, numBots+1), blocksImpersonators: policy.Impersonators == cc.Block, botCatalogue: botCatalogue}
	blocksAnyBot := false
	for id := 1; id <= numBots; id++ {
		bot := botCatalogue.Bot(uint16(id))
		compiled.hasPublishedRanges[id] = bot.Verify.Ranges != ""
		switch {
		case policy.Bots[bot.ID] == cc.Block:
			compiled.ruleOfBot[id] = ruleBot
		case policy.Bots[bot.ID] == cc.Allow:
		case policy.Categories[bot.Category] == cc.Block:
			compiled.ruleOfBot[id] = ruleCategory
		}
		blocksAnyBot = blocksAnyBot || compiled.ruleOfBot[id] != ruleNone
	}
	if !blocksAnyBot && !compiled.blocksImpersonators {
		return nil
	}
	return compiled
}

func newOutcomeCounts(numBots int) *outcomeCounts {
	return &outcomeCounts{ofBot: make([][outcomeKinds]atomic.Uint64, numBots+1)}
}

// Match names the rule that blocks the crawler, nil when it may pass.
func (p *CompiledPolicy) Match(bot uint16, client netip.Addr) (sources []string) {
	return ruleSources[p.BlockingRule(bot, client)]
}

// Count counts a request with a match, for the numbers in the dashboard.
func (p *CompiledPolicy) Count(bot uint16, blocked bool) {
	if blocked {
		p.add(bot, outcomeBlocked)
		return
	}
	p.add(bot, outcomeWouldBlock)
}

// BlockingRule returns the rule that blocks a request of a client that names bot (0: no
// bot of the catalogue), ruleNone when it may pass. The address is verified only when the
// impersonator rule needs it. The order is that of contract/crawlers.RuleFor: impersonator,
// then the bot, then its category. It does not allocate.
func (p *CompiledPolicy) BlockingRule(bot uint16, client netip.Addr) uint8 {
	if p == nil || bot == 0 || int(bot) >= len(p.ruleOfBot) {
		return ruleNone
	}
	if p.blocksImpersonators && p.hasPublishedRanges[bot] && p.botCatalogue.Verify(bot, client) == bots.BotMismatch {
		return ruleImpersonator
	}
	return p.ruleOfBot[bot]
}

// add counts one request. It does not allocate.
func (p *CompiledPolicy) add(bot uint16, outcome int) {
	if p == nil || int(bot) >= len(p.counts.ofBot) || outcome < 0 || outcome >= outcomeKinds {
		return
	}
	p.counts.ofBot[bot][outcome].Add(1)
}

var _ crawlers.CrawlerPolicy = (*CompiledPolicy)(nil)

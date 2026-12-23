package crawlers

import (
	"net/netip"
)

// CrawlerControl is a module with a crawler policy for each website. The gate
// asks it which rule matches, and decides itself what follows from that.
type CrawlerControl interface {
	// CrawlerPolicy returns the policy of a website, nil when it blocks
	// nothing.
	CrawlerPolicy(website string) CrawlerPolicy
}

// CrawlerPolicy is the policy of one website. The gate calls it for each
// request: it takes no lock and allocates nothing.
type CrawlerPolicy interface {
	// Match names the rule that blocks a crawler, as the sources of a decision
	// have it ("crawler:bot"); nil when it may pass. bot is its id in the bot
	// catalogue (BotMatcher); by the
	// address of the client the policy tells who only pretends to be it. The
	// slice belongs to the module: do not change it.
	Match(bot uint16, client netip.Addr) (sources []string)
	// Count counts a request with a match: blocked, or passed because schild
	// only observes or knows the address.
	Count(bot uint16, blocked bool)
}

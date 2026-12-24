package crawlers

import (
	"net/netip"
)

// CalledFromHotPath is what runs with every request. for_hot_path calls it.
type CalledFromHotPath interface {
	// CrawlerPolicy returns the policy of a website, nil when it blocks
	// nothing.
	CrawlerPolicy(website string) CrawlerPolicy
	// BotOf is the id of the bot that a User-Agent names, 0 for none.
	BotOf(userAgent string) uint16
}

// CrawlerPolicy is the policy of one website. It takes no lock and allocates nothing.
type CrawlerPolicy interface {
	// Match names the rule that blocks a crawler, as the sources of a decision
	// have it ("crawler:bot"); nil when it may pass. bot is that of BotOf; by the
	// address of the client the policy tells who only pretends to be it. The
	// slice belongs to the module: do not change it.
	Match(bot uint16, client netip.Addr) (sources []string)
	// Count counts a request with a match: blocked, or passed because schild
	// only observes or knows the address.
	Count(bot uint16, blocked bool)
}

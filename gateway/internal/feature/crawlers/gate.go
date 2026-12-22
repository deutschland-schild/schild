package crawlers

import (
	"net/netip"

	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
)

var (
	_ modules.CrawlerControl = (*CrawlersState)(nil)
	_ modules.CrawlerPolicy  = (*Table)(nil)
)

// ruleSources name the rules in the sources of a decision (fixed slices, so a
// hit does not allocate).
var ruleSources = [...][]string{
	RuleNone:         nil,
	RuleBot:          {"crawler:bot"},
	RuleCategory:     {"crawler:category"},
	RuleImpersonator: {"crawler:impersonator"},
}

// CrawlerPolicy returns the policy the gate checks a request against, nil when the
// website blocks no crawler.
func (c *CrawlersState) CrawlerPolicy(website string) modules.CrawlerPolicy {
	if t := c.Lookup(website); t != nil {
		return t
	}
	return nil // not a nil *Table: the gate compares with nil
}

// Match names the rule that blocks the crawler, nil when it may pass.
func (t *Table) Match(bot uint16, client netip.Addr) (sources []string) {
	return ruleSources[t.Rule(bot, client)]
}

// Count counts a request with a match, for the numbers in the dashboard.
func (t *Table) Count(bot uint16, blocked bool) {
	if blocked {
		t.Add(bot, OutBlocked)
		return
	}
	t.Add(bot, OutWouldBlock)
}

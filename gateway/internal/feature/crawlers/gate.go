package crawlers

import (
	"net/netip"

	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
)

var (
	_ modules.CrawlerControl = (*Control)(nil)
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

// CrawlerPolicy implements modules.CrawlerControl.
func (c *Control) CrawlerPolicy(website string) modules.CrawlerPolicy {
	if t := c.Lookup(website); t != nil {
		return t
	}
	return nil // not a nil *Table: the gate compares with nil
}

// Match implements modules.CrawlerPolicy.
func (t *Table) Match(bot uint16, client netip.Addr) (sources []string) {
	return ruleSources[t.Rule(bot, client)]
}

// Count implements modules.CrawlerPolicy.
func (t *Table) Count(bot uint16, blocked bool) {
	if blocked {
		t.Add(bot, OutBlocked)
		return
	}
	t.Add(bot, OutWouldBlock)
}

package crawlers

import (
	"context"

	"github.com/deutschland-schild/schild/gateway/internal/core/verdict"
)

// Compile-time check that *Control implements verdict.Stage.
var _ verdict.Stage = (*Control)(nil)

// StageID identifies this hot-path stage in verdict chains, logs, and metrics.
func (c *Control) StageID() string { return "crawlers" }

// Inspect evaluates the website's compiled crawler policy against req without
// taking locks or touching storage.
func (c *Control) Inspect(_ context.Context, req *verdict.Request) verdict.Verdict {
	if c == nil || req == nil {
		return verdict.Pass()
	}
	t := c.Lookup(req.Site)
	if t == nil {
		return verdict.Pass()
	}
	id := c.BotID(req.UserAgent)
	switch t.Rule(id, req.ClientIP) {
	case RuleBot:
		return verdict.Verdict{Action: verdict.ActionBlock, Stage: "crawlers", Reason: "crawler:bot"}
	case RuleCategory:
		return verdict.Verdict{Action: verdict.ActionBlock, Stage: "crawlers", Reason: "crawler:category"}
	case RuleImpersonator:
		return verdict.Verdict{Action: verdict.ActionBlock, Stage: "crawlers", Reason: "crawler:impersonator"}
	default:
		return verdict.Pass()
	}
}

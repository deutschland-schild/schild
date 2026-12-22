package allowlist

import (
	"context"

	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/core/verdict"
)

// Compile-time check that *List implements verdict.Stage.
var _ verdict.Stage = (*List)(nil)

// StageID identifies the allowlist stage in verdict chains, logs, and metrics.
func (l *List) StageID() string { return "allowlist" }

// Inspect checks whether req.ClientIP is allowlisted for req.Site at req.Now.
// BypassWAF entries return ActionAllow; NoBlock entries pass with reason
// "allowlist:no_block" so downstream stages can record would_block.
func (l *List) Inspect(_ context.Context, req *verdict.Request) verdict.Verdict {
	if l == nil || req == nil || !req.ClientIP.IsValid() {
		return verdict.Pass()
	}
	level, entry, _ := l.MatchFor(req.ClientIP, req.Site, req.Now)
	if level == "" {
		return verdict.Pass()
	}
	ruleID := ""
	if entry != nil {
		ruleID = entry.ID
	}
	if level == modules.AllowBypassWAF {
		return verdict.Verdict{
			Action: verdict.ActionAllow,
			Stage:  "allowlist",
			Reason: "allowlist:bypass_waf",
			RuleID: ruleID,
		}
	}
	return verdict.Verdict{
		Action: verdict.ActionPass,
		Stage:  "allowlist",
		Reason: "allowlist:no_block",
		RuleID: ruleID,
	}
}

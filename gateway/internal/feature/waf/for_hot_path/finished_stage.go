package for_hot_path

import (
	"github.com/deutschland-schild/schild/gateway/internal/feature/hot_path"
	"github.com/deutschland-schild/schild/gateway/internal/feature/waf"
)

// FinishedStage counts what the rules found, for the lists of the rules and the dashboard. It
// does so at the end and not in the inspection: a request that Caddy rewrites is inspected
// more than once, and counts once.
type FinishedStage struct {
	// dependencies
	waf waf.CalledFromHotPath
}

func NewFinishedStage(waf waf.CalledFromHotPath) *FinishedStage {
	return &FinishedStage{waf: waf}
}

func (s *FinishedStage) Finished(request hot_path.FinishedRequest) {
	if request.WAFInspected {
		s.waf.CountInspection(request.WAFRuleKeys, request.WAFDuration, request.Facts.Start.Add(request.Duration))
	}
}

var _ hot_path.FinishedStage = (*FinishedStage)(nil)

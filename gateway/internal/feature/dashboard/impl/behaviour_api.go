package impl

import (
	"strings"
	"time"

	"github.com/deutschland-schild/schild/contract/events"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/feature/behaviour"
)

// blocks and rules are the module schild.behaviour of the config that runs (FEAT-05,
// FEAT-06), nil in a build without it.
func (s *DashboardService) blocks() behaviour.Blocks {
	if s.core.Services == nil {
		return nil
	}
	b, _, _ := modules.Find[behaviour.Blocks](s.core.Services()) // two are refused with their config
	return b
}

func (s *DashboardService) rules() behaviour.Rules {
	if s.core.Services == nil {
		return nil
	}
	r, _, _ := modules.Find[behaviour.Rules](s.core.Services())
	return r
}

// limitsInForce are the rate limits, nil without the module.
func (s *DashboardService) limitsInForce() []behaviour.LimitInForce {
	if r := s.rules(); r != nil {
		return r.Rules().Limits
	}
	return nil
}

// Behaviour source and action names (contract/events carries the values;
// they live here so the dashboard does not import feature/behaviour).
const (
	behaviourActionObserve = "observe"
	behaviourActionBlock   = "block"

	behaviourReasonLearning    = "learning"
	behaviourReasonNetClass    = "net_class"
	behaviourReasonAllowlisted = "allowlisted"
	behaviourReasonReleased    = "released"

	behaviourFPHeaders = "headers"
	behaviourFPJA4     = "ja4"
)

// behaviourMaxBlock is the longest block of a data-centre address.
const behaviourMaxBlock = time.Duration(events.MaxBlockHostingS) * time.Second

// isBlockSource reports whether a decision source names a block (scenario,
// agent or by hand) rather than a single refused request.
func isBlockSource(source string) bool {
	return strings.HasPrefix(source, "behaviour:") || behaviour.BlockIsManual(source)
}

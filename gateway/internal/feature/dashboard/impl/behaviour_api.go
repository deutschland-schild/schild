package impl

import (
	"strings"
	"time"

	"github.com/deutschland-schild/schild/contract/events"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
)

// blocks and rules are the module schild.behaviour of the config that runs (FEAT-05,
// FEAT-06), nil in a build without it.
func (s *DashboardService) blocks() modules.Blocks {
	if s.core.Services == nil {
		return nil
	}
	b, _, _ := modules.Find[modules.Blocks](s.core) // two are refused with their config
	return b
}

func (s *DashboardService) rules() modules.BehaviourRules {
	if s.core.Services == nil {
		return nil
	}
	r, _, _ := modules.Find[modules.BehaviourRules](s.core)
	return r
}

// limitsInForce are the rate limits, nil without the module.
func (s *DashboardService) limitsInForce() []modules.LimitInForce {
	if r := s.rules(); r != nil {
		return r.Rules().Limits
	}
	return nil
}

// Behaviour source and action names (contract/events carries the values;
// they live here so the dashboard does not import feature/behaviour).
const (
	BehaviourActionObserve = "observe"
	BehaviourActionBlock   = "block"

	BehaviourReasonLearning    = "learning"
	BehaviourReasonNetClass    = "net_class"
	BehaviourReasonAllowlisted = "allowlisted"
	BehaviourReasonReleased    = "released"

	BehaviourFPHeaders = "headers"
	BehaviourFPJA4     = "ja4"
)

// BehaviourMaxBlock is the longest block of a data-centre address.
const BehaviourMaxBlock = time.Duration(events.MaxBlockHostingS) * time.Second

// isBlockSource reports whether a decision source names a block (scenario,
// agent or by hand) rather than a single refused request.
func isBlockSource(source string) bool {
	return strings.HasPrefix(source, "behaviour:") || modules.BlockIsManual(source)
}

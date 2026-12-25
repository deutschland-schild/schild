package impl

import (
	"context"
	"time"

	contractapi "github.com/deutschland-schild/schild/contract/agentapi"
	"github.com/deutschland-schild/schild/gateway/internal/feature/events/stored_events"
)

// What the agent API shows of the dashboard, next to the pages both have in common
// (dashboard.Pages).

// AgentIncidentBlock is blockBehindIncident in the form of the agent API.
func (s *DashboardService) AgentIncidentBlock(ctx context.Context, in *stored_events.Incident) *contractapi.IncidentBlock {
	b := s.blockBehindIncident(ctx, in)
	if b == nil {
		return nil
	}
	out := &contractapi.IncidentBlock{Source: b.Source, Until: b.Until, Level: b.Level, NetClass: b.NetClass, DurationS: b.DurationS, Persisted: b.Persisted,
		EndedAt: b.EndedAt, Incident: b.Incident, AgentReason: b.AgentReason}
	if b.SetBy != nil {
		out.SetBy = &contractapi.BlockSetBy{TokenID: b.SetBy.TokenID, TokenLabel: b.SetBy.TokenLabel}
	}
	return out
}

func (s *DashboardService) OverviewPage(ctx context.Context) any { return s.Overview(ctx) }

func (s *DashboardService) FalsePositivesPage(ctx context.Context, site string, from, to time.Time) (any, error) {
	return s.falsePositiveHints(ctx, site, from, to)
}

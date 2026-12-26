package dashboard

import (
	"context"
	"time"

	contractapi "github.com/deutschland-schild/schild/contract/agentapi"
	"github.com/deutschland-schild/schild/contract/websites"
	"github.com/deutschland-schild/schild/gateway/internal/feature/events/stored_events"
)

// Pages are the answers of the dashboard that the agent API and the integration
// API give too. They work while the dashboard is switched off as well.
type Pages interface {
	WebsiteList(now time.Time) websites.List
	// WebsiteDetail is false for a website this gateway does not have.
	WebsiteDetail(ctx context.Context, id string, now time.Time) (websites.Detail, bool)
	// SitesAffected are the websites a client touched in the 24 h up to t, nil for
	// none.
	SitesAffected(ctx context.Context, ip, site string, t time.Time) *websites.SitesAffected
	// AgentIncidentBlock is the timed block behind an incident, nil for none.
	AgentIncidentBlock(ctx context.Context, in *stored_events.Incident) *contractapi.IncidentBlock
	// OverviewPage and FalsePositivesPage are encoded as they are.
	OverviewPage(ctx context.Context) any
	FalsePositivesPage(ctx context.Context, site string, from, to time.Time) (any, error)
}

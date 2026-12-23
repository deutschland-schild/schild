package ruleset

import (
	"context"

	"github.com/deutschland-schild/schild/contract/rules"
)

// RuleRepositories are the repositories crs, crowdsec and local (ADR-0004), for
// the dashboard and the agent API. TEMPORARY: until the module brings its
// routes itself.
type RuleRepositories interface {
	Repositories() RepositoryList
	Repository(id string) (RepositoryView, error)
	Rules(f Filter) []Rule
	Rule(repository, id string) (RuleDetail, error)
	HasRule(repository, id string) bool
	SetState(ctx context.Context, id string, state rules.State, reset bool, a Actor) (RepositoryView, error)
	SetCRSSettings(ctx context.Context, id string, s CRSSettings) (RepositoryView, error)
	SetDisabled(ctx context.Context, repository, id string, disabled bool, note string, a Actor) (RuleDetail, error)
	Sync(ctx context.Context, id string) (SyncResult, error)
	Reset(ctx context.Context, id string) error
}

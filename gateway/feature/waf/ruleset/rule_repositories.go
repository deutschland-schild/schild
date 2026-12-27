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
	Repository(id rules.Repository) (RepositoryView, error)
	Rules(f Filter) []Rule
	Rule(repository rules.Repository, id string) (RuleDetail, error)
	HasRule(repository rules.Repository, id string) bool
	SetEnforcementMode(ctx context.Context, id rules.Repository, mode rules.EnforcementMode, reset bool, a Actor) (RepositoryView, error)
	SetCRSSettings(ctx context.Context, id rules.Repository, s CRSSettings) (RepositoryView, error)
	SetDisabled(ctx context.Context, repository rules.Repository, id string, disabled bool, note string, a Actor) (RuleDetail, error)
	Sync(ctx context.Context, id rules.Repository) (SyncResult, error)
	Reset(ctx context.Context, id rules.Repository) error
}

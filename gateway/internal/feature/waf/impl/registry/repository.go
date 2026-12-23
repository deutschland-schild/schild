package registry

import (
	"context"

	"github.com/deutschland-schild/schild/contract/rules"
	"github.com/deutschland-schild/schild/gateway/internal/feature/waf/impl/engine"
	"github.com/deutschland-schild/schild/gateway/internal/feature/waf/ruleset"
)

// RepositoryRule is one rule of a repository with the facts of contract/rules that do
// not depend on mode and state.
type RepositoryRule struct {
	ID       string
	Name     string
	Msg      string
	Version  string
	Paranoia int
	File     string
	SecLang  string
	// Input carries origin, settling and, for crowdsec, the decisions. The
	// registry adds the decisions of crs and local.
	Input    rules.Input
	Crowdsec *ruleset.CrowdsecRule
}

// Repository is one source of WAF rules. A
// later one (the Schild network, signed CRS packages) comes only through
// schild.yaml and its own decision.
type Repository interface {
	// ID is crs, crowdsec or local.
	ID() string
	// Rules lists every rule the repository has, running or waiting.
	Rules() []RepositoryRule
	// Describe fills the repository's own object of the API (crs, crowdsec or
	// local), its name, origin, licence, last change and skipped count.
	Describe(v *ruleset.RepositoryView, state rules.State)
	// Apply puts the repository's rules into a WAF configuration for its
	// state, without the rules in disabled. Rules that arrive at run time
	// (crowdsec) go through the composer on their own and leave cfg alone.
	Apply(cfg *engine.Config, state rules.State, disabled []int)
	// Sync loads what the repository's source has now; Reset goes back to
	// what the image shipped. ruleset.ErrNotSupported where it means nothing.
	Sync(ctx context.Context) (ruleset.SyncResult, error)
	Reset(ctx context.Context) error
}

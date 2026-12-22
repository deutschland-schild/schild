package registry

import (
	"context"

	"github.com/deutschland-schild/schild/contract/rules"
	"github.com/deutschland-schild/schild/gateway/internal/feature/waf/impl/engine"
	"github.com/deutschland-schild/schild/gateway/internal/feature/waf/ruleset"
)

// The types and errors of the APIs, by their short names.
type (
	Actor          = ruleset.Actor
	CRSInfo        = ruleset.CRSInfo
	CRSSettings    = ruleset.CRSSettings
	Counts         = ruleset.Counts
	Decision       = ruleset.Decision
	Filter         = ruleset.Filter
	LocalFile      = ruleset.LocalFile
	LocalInfo      = ruleset.LocalInfo
	Owner          = ruleset.Owner
	RepositoryList = ruleset.RepositoryList
	RepositoryView = ruleset.RepositoryView
	Rule           = ruleset.Rule
	RuleDetail     = ruleset.RuleDetail
	SyncError      = ruleset.SyncError
	SyncResult     = ruleset.SyncResult
	TokenRef       = ruleset.TokenRef
	WebsiteState   = ruleset.WebsiteState
)

// Entry is one rule of a repository with the facts of contract/rules that do
// not depend on mode and state.
type Entry struct {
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

// Repository is one source of WAF rules. Every repository implements it; a
// later one (the Schild network, signed CRS packages) comes only through
// schild.yaml and its own decision.
type Repository interface {
	// ID is crs, crowdsec or local.
	ID() string
	// Rules lists every rule the repository has, running or waiting.
	Rules() []Entry
	// Describe fills the repository's own object of the API (crs, crowdsec or
	// local), its name, origin, licence, last change and skipped count.
	Describe(v *RepositoryView, state string)
	// Apply puts the repository's rules into a WAF configuration for its
	// state, without the rules in disabled. Rules that arrive at run time
	// (crowdsec) go through the composer on their own and leave cfg alone.
	Apply(cfg *engine.Config, state string, disabled []int)
	// Sync loads what the repository's source has now; Reset goes back to
	// what the image shipped. ruleset.ErrNotSupported where it means nothing.
	Sync(ctx context.Context) (SyncResult, error)
	Reset(ctx context.Context) error
}

package waf

import (
	"context"

	"github.com/deutschland-schild/schild/contract/config"
	"github.com/deutschland-schild/schild/gateway/internal/feature/waf/ruleset"
)

// RuleSettings is where the state of a repository lives: schild.yaml and the
// settings overlay of the app.
type RuleSettings interface {
	// Config is the effective configuration, overlay included.
	Config() *config.Site
	// RuleState returns the state in schild.yaml ("" when absent), the
	// overlay value ("" when none) and who set it.
	RuleState(repository string) (base, overlay string, owner ruleset.Owner)
	// SetRuleState writes the overlay value (or drops it with reset) and its
	// owner, validates the result like schild.yaml and makes it effective.
	SetRuleState(ctx context.Context, repository, state string, reset bool, owner ruleset.Owner) error
	// CRSSettings returns paranoia level and blocking threshold of
	// schild.yaml (zero when absent).
	CRSSettings() ruleset.CRSSettings
	// SetCRSSettings replaces the overlay values of rules.crs (zero drops
	// one), validates the result like schild.yaml and makes it effective.
	SetCRSSettings(ctx context.Context, s ruleset.CRSSettings) error
}

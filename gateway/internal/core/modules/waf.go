package modules

import (
	"context"
	"time"

	"github.com/deutschland-schild/schild/contract/config"
	"github.com/deutschland-schild/schild/contract/rules"
	"github.com/deutschland-schild/schild/gateway/internal/feature/waf"
	"github.com/deutschland-schild/schild/gateway/internal/feature/waf/ruleset"
)

// What the gateway knows of the module that inspects requests with rules
// (FEAT-02).

// WAF inspects requests. The gate asks it for every one.
type WAF interface {
	// Instance is the compiled rules that run now. A request keeps the
	// instance it began with. nil: there is none yet, and nothing passes.
	Instance() waf.Instance
	// Effect says what a matched rule does right now (contract/rules, ADR-0004):
	// the one per-request lookup of every repository. For crs and local id is
	// any rule of the repository, for crowdsec the base id.
	Effect(website, repository string, id int, mode string, now time.Time) rules.Rule
}

// RuleRepositories are the repositories crs, crowdsec and local (ADR-0004), for
// the dashboard and the agent API. TEMPORARY: until the module brings its
// routes itself.
type RuleRepositories interface {
	Repositories() ruleset.RepositoryList
	Repository(id string) (ruleset.RepositoryView, error)
	Rules(f ruleset.Filter) []ruleset.Rule
	Rule(repository, id string) (ruleset.RuleDetail, error)
	HasRule(repository, id string) bool
	SetState(ctx context.Context, id, state string, reset bool, a ruleset.Actor) (ruleset.RepositoryView, error)
	SetCRSSettings(ctx context.Context, id string, s ruleset.CRSSettings) (ruleset.RepositoryView, error)
	SetDisabled(ctx context.Context, repository, id string, disabled bool, note string, a ruleset.Actor) (ruleset.RuleDetail, error)
	Sync(ctx context.Context, id string) (ruleset.SyncResult, error)
	Reset(ctx context.Context, id string) error
}

// Rules is the module that inspects requests, as the app needs it.
type Rules interface {
	WAF
	RuleRepositories
	// LocalText is the text of the running rules of rules.d.
	LocalText() string
	// ReloadLocal reads rules.d again, after SIGHUP.
	ReloadLocal(ctx context.Context)
	// SetExceptions builds the rules with other rule exceptions (ADR-0006). A
	// build that fails changes nothing. TEMPORARY: until the exceptions are a
	// part of the module.
	SetExceptions(text string) error
	// ReloadShared takes the states, settings and disabled rules another node of the
	// group stored. crs says whether the CRS runs afterwards. TEMPORARY, as
	// Hub: until a module can speak with the group itself.
	ReloadShared(ctx context.Context) (crs bool, err error)
	Hub() HubOfGroup
}

// HubOfGroup is what a group of gateways needs of the source of the hub rules,
// so that every node runs the same set (ADR-0010).
type HubOfGroup interface {
	SharedIndex() (ruleset.IndexInfo, []byte, bool)
	WantsIndex(ruleset.IndexInfo) bool
	TakeIndex(ctx context.Context, in ruleset.IndexInfo, gz []byte) error
	// SetOnReset and ResetOfGroup make a reset hold for the group.
	SetOnReset(func(at time.Time))
	ResetOfGroup(ctx context.Context, at time.Time) error
}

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

// ForWAF is what the app does for the module schild.waf. TEMPORARY: until the
// settings, the rule exceptions and the counters have a place of their own.
type ForWAF struct {
	Settings RuleSettings
	// Exceptions are the rule exceptions in force as SecLang (ADR-0006).
	Exceptions func() (string, error)
	// Mode is the mode the gate runs in.
	Mode func() string
	// Hits are the rule hits of the last 24 h by rule id and the requests of
	// that window.
	Hits func(now time.Time) (map[string]int64, int64)
	// Websites are the ids of the websites schild serves.
	Websites func() []string
	// OnLocal is called with the text of rules.d after it changed.
	OnLocal func(text string)
	Now     func() time.Time
}

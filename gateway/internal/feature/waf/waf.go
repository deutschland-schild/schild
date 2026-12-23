package waf

import (
	"context"
	"time"

	"github.com/deutschland-schild/schild/contract/rules"
	"github.com/deutschland-schild/schild/gateway/internal/feature/waf/ruleset"
)

// WAF inspects requests. The gate asks it for every one.
type WAF interface {
	// Instance is the compiled rules that run now. A request keeps the
	// instance it began with. nil: there is none yet, and nothing passes.
	Instance() Instance
	// Effect says what a matched rule does right now (contract/rules, ADR-0004):
	// the one per-request lookup of every repository. For crs and local id is
	// any rule of the repository, for crowdsec the base id.
	Effect(website string, repository rules.Repository, id int, mode string, now time.Time) rules.Rule
}

// Rules is the module that inspects requests, as the app needs it.
type Rules interface {
	WAF
	HasRule(repository rules.Repository, id string) bool
	// State is the state in force of a repository: off, detect or block.
	State(repository rules.Repository) rules.State
	// CRSSettings are the values in force of the OWASP CRS.
	CRSSettings() ruleset.CRSSettings
	// SettingsText names all settings in force: it is another text when one of them is
	// another one.
	SettingsText() string
	// SettingsDropped: changes in schild.db cannot be used and are not applied, and
	// nobody has changed a setting since.
	SettingsDropped() bool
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

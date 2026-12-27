package waf

import (
	"time"

	"github.com/deutschland-schild/schild/contract/rules"
	"github.com/deutschland-schild/schild/gateway/feature/waf/ruleset"
)

// WAF is the rules in force. The module asks it for every request.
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
	// EnforcementMode is the mode in force of a repository: off, detect or block.
	EnforcementMode(repository rules.Repository) rules.EnforcementMode
	// OwnEnforcementModes are the modes that the website sets itself in its site block. Where it sets
	// none, that of the gateway is in force.
	OwnEnforcementModes(website string) rules.WebsiteEnforcementModes
	// CRSSettings are the values in force of the OWASP CRS.
	CRSSettings() ruleset.CRSSettings
	// SettingsText names all settings in force: it is another text when one of them is
	// another one.
	SettingsText() string
	// SettingsDropped: changes in schild.db cannot be used and are not applied, and
	// nobody has changed a setting since.
	SettingsDropped() bool
	// LocalRulesText is the text of the running rules of rules.d.
	LocalRulesText() string
}
